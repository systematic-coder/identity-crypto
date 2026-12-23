//! The tonic layer, from the spec's Tests section: an allow-listed method passes
//! unsigned; a signed request reaches the handler with its caller; a body whose
//! hash differs from the signed hash is refused. Built with `--features tonic`.

use crate::grpc::TrustedDevices;
use crate::grpc::{
    MethodKind, RequestAuthLayer, SessionEnded, SignRequests, Verifier, REQUEST_HEADER,
};
use crate::testkit::{block_on, FakeClock, RecordDevices, StaticDevices, TestPrincipal};
use crate::{
    audience_for, seal_request, Clock, ClockTolerance, KeyRecord, LookupError, NonceCaps,
    RequestSigner, VerifiedCaller, MAX_BODY_BYTES, SESSION_SECONDS,
};
use bytes::Bytes;
use http::{Request, Response};
use http_body::{Body as HttpBody, Frame};
use http_body_util::{BodyExt, Full};
use identity_crypto::{pb, PrincipalId, PublicKey, Timestamp};
use prost::Message;
use std::collections::VecDeque;
use std::convert::Infallible;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use tonic::body::Body;
use tonic::metadata::{MetadataMap, MetadataValue};
use tower::{service_fn, Layer, Service, ServiceExt};

const SERVER: &str = "server-1";
pub(super) const PATH: &str = "/acme.v1.Inventory/ListItems";
const HEALTH: &str = "/acme.v1.Inventory/Health";
const DELETE: &str = "/acme.v1.Inventory/DeleteItem";
pub(super) const WATCH: &str = "/acme.v1.Inventory/Watch";
const UPLOAD: &str = "/acme.v1.Inventory/Upload";
const CHAT: &str = "/acme.v1.Inventory/Chat";
const MYSTERY: &str = "/acme.v1.Inventory/Mystery";
/// Declared client-streaming, but with no body type: unregistered.
const GHOST: &str = "/acme.v1.Inventory/Ghost";
const BODY_TYPE: &str = "type.googleapis.com/acme.v1.ListItemsRequest";
pub(super) const MESSAGE: &[u8] = b"\x0a\x03abc";
pub(super) const T0: i64 = 1_800_000_000;

fn body_type_of(path: &str) -> Option<&'static str> {
    match path {
        PATH => Some(BODY_TYPE),
        HEALTH => Some("type.googleapis.com/acme.v1.HealthRequest"),
        DELETE => Some("type.googleapis.com/acme.v1.DeleteItemRequest"),
        WATCH => Some("type.googleapis.com/acme.v1.WatchRequest"),
        UPLOAD => Some("type.googleapis.com/acme.v1.UploadRequest"),
        CHAT => Some("type.googleapis.com/acme.v1.ChatRequest"),
        _ => None,
    }
}

fn kind_of(path: &str) -> MethodKind {
    match path {
        WATCH => MethodKind::ServerStreaming,
        UPLOAD => MethodKind::ClientStreaming,
        CHAT => MethodKind::Bidi,
        GHOST => MethodKind::ClientStreaming,
        _ => MethodKind::Unary,
    }
}

/// A gRPC length-prefixed frame around one uncompressed message.
pub(super) fn framed(message: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8];
    out.extend((message.len() as u32).to_be_bytes());
    out.extend_from_slice(message);
    out
}

pub(super) fn request(path: &str, body: Vec<u8>) -> Request<Body> {
    Request::builder()
        .uri(path)
        .body(Body::new(Full::new(Bytes::from(body))))
        .expect("a request")
}

fn with_header(req: &mut Request<Body>, signed: &pb::SignedMessage) {
    let mut metadata = MetadataMap::new();
    metadata.insert_bin(
        REQUEST_HEADER,
        MetadataValue::from_bytes(&signed.encode_to_vec()),
    );
    *req.headers_mut() = metadata.into_headers();
}

pub(super) fn grpc_status(resp: &Response<Body>) -> Option<String> {
    resp.headers()
        .get("grpc-status")
        .map(|v| v.to_str().expect("ascii").to_owned())
}

/// The server side: a verifier over a shared device table, and the layer
/// wrapping a handler that records what it sees.
pub(super) struct Server {
    pub(super) clock: Arc<FakeClock>,
    devices: Arc<StaticDevices>,
    genesis: PublicKey,
    signer: Arc<RequestSigner>,
    caps: NonceCaps,
    seen: Arc<Mutex<Option<PrincipalId>>>,
    /// How many requests reached the handler, and the byte length of the last body.
    reached: Arc<Mutex<(u32, usize)>>,
    /// The `Debug` of every refusal the layer made, in order.
    refusals: Arc<Mutex<Vec<String>>>,
    /// What a streaming response yields: the handler's body reads from here.
    pub(super) stream: Arc<Mutex<VecDeque<Bytes>>>,
    /// The marker the last request carried, if it carried one.
    ended: Arc<Mutex<Option<SessionEnded>>>,
}

pub(super) fn server() -> Server {
    server_with(NonceCaps::default())
}

fn server_with(caps: NonceCaps) -> Server {
    let clock = FakeClock::new(T0);
    let principal = TestPrincipal::new();
    let genesis = principal.genesis.clone();
    let devices = Arc::new(StaticDevices::new());
    devices.trust(&genesis, &principal.device_key());
    let signer = Arc::new(principal.signer(clock.clone()));
    Server {
        clock,
        devices,
        genesis,
        signer,
        caps,
        seen: Arc::new(Mutex::new(None)),
        reached: Arc::new(Mutex::new((0, 0))),
        refusals: Arc::new(Mutex::new(Vec::new())),
        stream: Arc::new(Mutex::new(VecDeque::new())),
        ended: Arc::new(Mutex::new(None)),
    }
}

impl Server {
    pub(super) fn client_with_reject(
        &self,
        reject: impl Fn(crate::AuthError) -> tonic::Status + Clone + Send + Sync + 'static,
    ) -> impl Service<Request<Body>, Response = Response<Body>, Error = Infallible, Future: Send>
           + Clone
           + Send {
        let verifier = Arc::new(Verifier::new(
            self.devices.clone(),
            ClockTolerance::default(),
            self.caps,
        ));
        let clock: Arc<dyn Clock> = self.clock.clone();
        let layer = RequestAuthLayer::new(
            verifier,
            clock,
            SERVER,
            body_type_of,
            |path: &str| path == HEALTH,
            reject,
        )
        .method_kinds(kind_of);
        SignRequests::new(self.signer.clone(), SERVER, body_type_of)
            .method_kinds(kind_of)
            .pass_through(|path| path == HEALTH)
            .layer(layer.layer(self.handler()))
    }

    fn layer(&self) -> RequestAuthLayer<Arc<StaticDevices>> {
        let verifier = Arc::new(Verifier::new(
            self.devices.clone(),
            ClockTolerance::default(),
            self.caps,
        ));
        let clock: Arc<dyn Clock> = self.clock.clone();
        let refusals = self.refusals.clone();
        RequestAuthLayer::new(
            verifier,
            clock,
            SERVER,
            body_type_of,
            |path: &str| path == HEALTH,
            move |err| {
                refusals.lock().expect("lock").push(format!("{err:?}"));
                crate::grpc::default_reject(err)
            },
        )
        .method_kinds(kind_of)
    }

    fn ended(&self) -> Option<SessionEnded> {
        self.ended.lock().expect("lock").clone()
    }

    fn refusals(&self) -> Vec<String> {
        self.refusals.lock().expect("lock").clone()
    }

    fn handler_calls(&self) -> u32 {
        self.reached.lock().expect("lock").0
    }

    /// The handler behind the layer: records the caller and the body it was
    /// given, and answers OK with the stream queue as the response body.
    fn handler(
        &self,
    ) -> impl Service<Request<Body>, Response = Response<Body>, Error = Infallible, Future: Send>
           + Clone
           + Send {
        let seen = self.seen.clone();
        let reached = self.reached.clone();
        let stream = self.stream.clone();
        let ended = self.ended.clone();
        service_fn(move |req: Request<Body>| {
            let seen = seen.clone();
            let reached = reached.clone();
            let stream = stream.clone();
            let ended = ended.clone();
            async move {
                *ended.lock().expect("lock") = req.extensions().get::<SessionEnded>().cloned();
                *seen.lock().expect("lock") = req
                    .extensions()
                    .get::<VerifiedCaller>()
                    .map(|c| c.principal().clone());
                let body = req.into_body().collect().await.expect("a body").to_bytes();
                let mut reached = reached.lock().expect("lock");
                *reached = (reached.0 + 1, body.len());
                Ok::<_, Infallible>(Response::new(Body::new(Queue(stream))))
            }
        })
    }

    fn protected(
        &self,
    ) -> impl Service<Request<Body>, Response = Response<Body>, Error = Infallible, Future: Send>
           + Clone
           + Send {
        self.layer().layer(self.handler())
    }

    /// The client layer over the protected server.
    pub(super) fn client(
        &self,
    ) -> impl Service<Request<Body>, Response = Response<Body>, Error = Infallible, Future: Send>
           + Clone
           + Send {
        SignRequests::new(self.signer.clone(), SERVER, body_type_of)
            .method_kinds(kind_of)
            .pass_through(|path| path == HEALTH)
            .layer(self.protected())
    }
}

/// A response body that yields what is queued and, when the queue is empty,
/// waits (never ends by itself) until something wakes it.
struct Queue(Arc<Mutex<VecDeque<Bytes>>>);

impl HttpBody for Queue {
    type Data = Bytes;
    type Error = tonic::Status;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, tonic::Status>>> {
        match self.0.lock().expect("lock").pop_front() {
            Some(data) => Poll::Ready(Some(Ok(Frame::data(data)))),
            None => Poll::Pending,
        }
    }
}

/// A request body that must never be read.
struct Unread;

impl HttpBody for Unread {
    type Data = Bytes;
    type Error = tonic::Status;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, tonic::Status>>> {
        panic!("the layer read a body it should have refused unread");
    }
}

/// Polls a body once, without a runtime to wake it.
pub(super) fn poll_once(body: &mut Body) -> Poll<Option<Result<Frame<Bytes>, tonic::Status>>> {
    let mut cx = Context::from_waker(Waker::noop());
    Pin::new(body).poll_frame(&mut cx)
}

#[test]
fn an_allow_listed_method_passes_without_a_signature() {
    let s = server();
    let svc = s.protected();
    let resp = block_on(svc.oneshot(request(HEALTH, framed(b"")))).expect("infallible");
    assert_eq!(resp.status(), 200);
    assert_eq!(grpc_status(&resp), None, "the handler answered");
    assert!(
        s.seen.lock().unwrap().is_none(),
        "an allow-listed call has no caller"
    );
}

#[test]
fn a_signed_request_reaches_the_handler_with_its_caller() {
    let s = server();
    let client = SignRequests::new(s.signer.clone(), SERVER, body_type_of).layer(s.protected());
    let resp = block_on(client.oneshot(request(PATH, framed(MESSAGE)))).expect("infallible");
    assert_eq!(grpc_status(&resp), None, "accepted");
    assert_eq!(
        s.seen.lock().unwrap().clone(),
        Some(PrincipalId::from_genesis(s.genesis.clone()))
    );
}

#[test]
fn an_unsigned_request_to_a_protected_method_is_unauthenticated() {
    let s = server();
    let resp = block_on(s.protected().oneshot(request(PATH, framed(MESSAGE)))).expect("infallible");
    assert_eq!(grpc_status(&resp).as_deref(), Some("16"), "UNAUTHENTICATED");
    assert!(s.seen.lock().unwrap().is_none());
}

#[test]
fn a_body_that_differs_from_the_signed_body_is_refused() {
    let s = server();
    let signed = seal_request(
        &s.signer,
        &crate::audience_for("acme.v1.Inventory", "ListItems", SERVER),
        BODY_TYPE,
        MESSAGE,
    )
    .expect("sealing");
    let mut req = request(PATH, framed(b"\x0a\x03abd"));
    with_header(&mut req, &signed);
    let resp = block_on(s.protected().oneshot(req)).expect("infallible");
    assert_eq!(
        grpc_status(&resp).as_deref(),
        Some("16"),
        "one byte differs: refused"
    );
    assert_eq!(error_code(&resp), "identity.request_auth.verify");
    assert!(s.seen.lock().unwrap().is_none());
}

#[test]
fn a_lookup_outage_reaches_the_caller_as_unavailable() {
    let s = server();
    s.devices.set_unavailable(true);
    let client = SignRequests::new(s.signer.clone(), SERVER, body_type_of).layer(s.protected());
    let resp = block_on(client.oneshot(request(PATH, framed(MESSAGE)))).expect("infallible");
    assert_eq!(
        grpc_status(&resp).as_deref(),
        Some("14"),
        "UNAVAILABLE, not UNAUTHENTICATED"
    );
}

#[test]
fn a_body_over_the_limit_is_refused_before_it_is_verified() {
    let s = server();
    let big = vec![0u8; MAX_BODY_BYTES + 1];
    let audience = crate::audience_for("acme.v1.Inventory", "ListItems", SERVER);
    let signed = seal_request(&s.signer, &audience, BODY_TYPE, &big).expect("sealing");
    let mut req = request(PATH, framed(&big));
    with_header(&mut req, &signed);
    let resp = block_on(s.protected().oneshot(req)).expect("infallible");
    assert_eq!(
        grpc_status(&resp).as_deref(),
        Some("8"),
        "RESOURCE_EXHAUSTED"
    );
}

// Item 5: the layer refuses what the core refuses, with the cause and the status.

fn sealed_for(s: &Server, path_service: &str, method: &str, server_id: &str) -> pb::SignedMessage {
    seal_request(
        &s.signer,
        &audience_for(path_service, method, server_id),
        BODY_TYPE,
        MESSAGE,
    )
    .expect("sealing")
}

#[test]
fn a_request_signed_for_another_server_is_refused_for_its_audience() {
    let s = server();
    let client = SignRequests::new(s.signer.clone(), "server-2", body_type_of).layer(s.protected());
    let resp = block_on(client.oneshot(request(PATH, framed(MESSAGE)))).expect("infallible");
    assert_eq!(grpc_status(&resp).as_deref(), Some("16"));
    assert_eq!(s.refusals(), ["Audience"]);
    assert_eq!(s.handler_calls(), 0);
}

#[test]
fn a_request_signed_for_another_method_is_refused_for_its_audience() {
    let s = server();
    // A valid signature for DeleteItem, presented on ListItems.
    let signed = sealed_for(&s, "acme.v1.Inventory", "DeleteItem", SERVER);
    let mut req = request(PATH, framed(MESSAGE));
    with_header(&mut req, &signed);
    let resp = block_on(s.protected().oneshot(req)).expect("infallible");
    assert_eq!(grpc_status(&resp).as_deref(), Some("16"));
    assert_eq!(s.refusals(), ["Audience"]);
    assert_eq!(s.handler_calls(), 0);
}

#[test]
fn a_replayed_request_is_refused_at_the_layer() {
    let s = server();
    let signed = sealed_for(&s, "acme.v1.Inventory", "ListItems", SERVER);
    let svc = s.protected();
    let mut first = request(PATH, framed(MESSAGE));
    with_header(&mut first, &signed);
    let resp = block_on(svc.clone().oneshot(first)).expect("infallible");
    assert_eq!(grpc_status(&resp), None, "the first is accepted");

    let mut again = request(PATH, framed(MESSAGE));
    with_header(&mut again, &signed);
    let resp = block_on(svc.oneshot(again)).expect("infallible");
    assert_eq!(grpc_status(&resp).as_deref(), Some("16"));
    assert_eq!(s.refusals(), ["Replayed"]);
    assert_eq!(s.handler_calls(), 1, "the replay never reached the handler");
}

#[test]
fn a_full_nonce_cache_is_resource_exhausted_at_the_layer() {
    let s = server_with(NonceCaps {
        per_key: 1,
        total: 16,
    });
    let svc = s.protected();
    for expected in [None, Some("8")] {
        let signed = sealed_for(&s, "acme.v1.Inventory", "ListItems", SERVER);
        let mut req = request(PATH, framed(MESSAGE));
        with_header(&mut req, &signed);
        let resp = block_on(svc.clone().oneshot(req)).expect("infallible");
        assert_eq!(grpc_status(&resp).as_deref(), expected);
    }
    assert_eq!(s.refusals(), ["Busy"]);
}

#[test]
fn a_method_with_no_body_type_is_refused_as_unknown() {
    let s = server();
    let resp =
        block_on(s.protected().oneshot(request(MYSTERY, framed(MESSAGE)))).expect("infallible");
    assert_eq!(grpc_status(&resp).as_deref(), Some("16"));
    assert_eq!(s.refusals(), [format!("UnknownMethod({MYSTERY:?})")]);
    assert_eq!(s.handler_calls(), 0);
}

// Item 2: the client layer against the server layer, and what the client sends.

/// A client over a service that records the request it is handed.
fn recording_client(
    s: &Server,
    seen: Arc<Mutex<Vec<(http::HeaderMap, Bytes)>>>,
) -> impl Service<Request<Body>, Response = Response<Body>, Error = Infallible, Future: Send>
       + Clone
       + Send {
    let inner = service_fn(move |req: Request<Body>| {
        let seen = seen.clone();
        async move {
            let (parts, body) = req.into_parts();
            let bytes = body.collect().await.expect("a body").to_bytes();
            seen.lock().expect("lock").push((parts.headers, bytes));
            Ok::<_, Infallible>(Response::new(Body::default()))
        }
    });
    SignRequests::new(s.signer.clone(), SERVER, body_type_of)
        .pass_through(|path| path == HEALTH)
        .layer(inner)
}

#[test]
fn the_client_attaches_the_header_and_signs_the_message_without_its_frame() {
    let s = server();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let client = recording_client(&s, seen.clone());
    block_on(client.oneshot(request(PATH, framed(MESSAGE)))).expect("infallible");

    let seen = seen.lock().unwrap();
    let (headers, body) = &seen[0];
    let metadata = MetadataMap::from_headers(headers.clone());
    let signed = pb::SignedMessage::decode(
        metadata
            .get_bin(REQUEST_HEADER)
            .expect("the header is attached")
            .to_bytes()
            .expect("valid binary metadata"),
    )
    .expect("a SignedMessage");
    assert!(signed.body.is_empty(), "the header leaves the body out");
    identity_crypto::verify_p256(
        &PublicKey::try_from(
            match signed.signer.as_ref().and_then(|c| c.chain.as_ref()) {
                Some(pb::signer_chain::Chain::SelfRooted(r)) => r
                    .session
                    .as_ref()
                    .and_then(|c| c.session.as_ref())
                    .expect("a session key"),
                other => panic!("a self-rooted chain, got {other:?}"),
            },
        )
        .expect("a key"),
        &identity_crypto::transcripts::signed_message_transcript(
            &signed,
            identity_crypto::MessageBody::Detached(MESSAGE),
        )
        .expect("a transcript"),
        &signed.signature,
    )
    .expect("the signature covers the message, not the 5-byte frame");
    assert_eq!(signed.body_type, BODY_TYPE);
    assert_eq!(
        signed.audience,
        audience_for("acme.v1.Inventory", "ListItems", SERVER)
    );
    assert_eq!(
        body.as_ref(),
        framed(MESSAGE),
        "the request itself goes out unchanged"
    );
}

#[test]
fn a_method_with_no_body_type_goes_out_unsigned() {
    let s = server();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let client = recording_client(&s, seen.clone());
    block_on(client.oneshot(request(MYSTERY, framed(MESSAGE)))).expect("infallible");

    let seen = seen.lock().unwrap();
    let (headers, body) = &seen[0];
    assert!(
        headers.get(REQUEST_HEADER).is_none(),
        "no header: not signed"
    );
    assert_eq!(body.as_ref(), framed(MESSAGE));
}

#[test]
fn a_signed_request_authenticates_end_to_end_and_the_handler_gets_the_whole_frame() {
    let s = server();
    let resp = block_on(s.client().oneshot(request(PATH, framed(MESSAGE)))).expect("infallible");
    assert_eq!(grpc_status(&resp), None);
    assert!(s.refusals().is_empty());
    assert_eq!(
        *s.reached.lock().unwrap(),
        (1, framed(MESSAGE).len()),
        "the handler reads the same framed bytes the client sent"
    );
}

// Item 7 and 8: buffering is capped on both sides; pass-through is not buffered.

#[test]
fn the_client_refuses_a_request_body_over_the_limit_without_sending_it() {
    let s = server();
    let big = vec![0u8; MAX_BODY_BYTES + 1];
    let resp = block_on(s.client().oneshot(request(PATH, framed(&big)))).expect("infallible");
    assert_eq!(
        grpc_status(&resp).as_deref(),
        Some("8"),
        "RESOURCE_EXHAUSTED"
    );
    assert_eq!(s.handler_calls(), 0);
    assert!(s.refusals().is_empty(), "it never reached the server layer");
}

#[test]
fn a_pass_through_call_larger_than_the_buffering_cap_still_succeeds() {
    let s = server();
    let big = vec![7u8; MAX_BODY_BYTES + 1];
    let resp = block_on(s.client().oneshot(request(HEALTH, framed(&big)))).expect("infallible");
    assert_eq!(
        grpc_status(&resp),
        None,
        "neither side buffered or limited it"
    );
    assert_eq!(
        *s.reached.lock().unwrap(),
        (1, framed(&big).len()),
        "the handler got every byte"
    );
    assert!(s.seen.lock().unwrap().is_none(), "unsigned: no caller");
}

// Item 1: streaming.

#[test]
fn a_client_streaming_or_bidi_request_is_refused_unread() {
    let s = server();
    for path in [UPLOAD, CHAT] {
        let req = Request::builder()
            .uri(path)
            .body(Body::new(Unread))
            .expect("a request");
        let resp = block_on(s.protected().oneshot(req)).expect("infallible");
        assert_eq!(
            grpc_status(&resp).as_deref(),
            Some("12"),
            "{path}: UNIMPLEMENTED"
        );
    }
    assert_eq!(
        s.refusals(),
        [
            format!("StreamingRequestUnsupported({UPLOAD:?})"),
            format!("StreamingRequestUnsupported({CHAT:?})")
        ]
    );
    assert_eq!(s.handler_calls(), 0);
}

#[test]
fn the_client_refuses_a_streaming_request_unread() {
    let s = server();
    for path in [UPLOAD, CHAT] {
        let req = Request::builder()
            .uri(path)
            .body(Body::new(Unread))
            .expect("a request");
        let resp = block_on(s.client().oneshot(req)).expect("infallible");
        assert_eq!(
            grpc_status(&resp).as_deref(),
            Some("12"),
            "{path}: UNIMPLEMENTED"
        );
    }
    assert_eq!(s.handler_calls(), 0);
    assert!(
        s.refusals().is_empty(),
        "refused by the client, before the server"
    );
}

#[test]
fn an_unregistered_streaming_method_is_refused_as_streaming_by_the_server() {
    let s = server();
    let req = Request::builder()
        .uri(GHOST)
        .body(Body::new(Unread))
        .expect("a request");
    let resp = block_on(s.protected().oneshot(req)).expect("infallible");
    assert_eq!(
        grpc_status(&resp).as_deref(),
        Some("12"),
        "UNIMPLEMENTED, not UNAUTHENTICATED"
    );
    assert_eq!(
        s.refusals(),
        [format!("StreamingRequestUnsupported({GHOST:?})")]
    );
    assert_eq!(s.handler_calls(), 0);
}

#[test]
fn an_unregistered_streaming_method_is_refused_unread_by_the_client() {
    let s = server();
    let req = Request::builder()
        .uri(GHOST)
        .body(Body::new(Unread))
        .expect("a request");
    let resp = block_on(s.client().oneshot(req)).expect("infallible");
    assert_eq!(
        grpc_status(&resp).as_deref(),
        Some("12"),
        "refused by the client, not sent out unsigned"
    );
    assert_eq!(s.handler_calls(), 0);
    assert!(
        s.refusals().is_empty(),
        "the request never reached the server"
    );
}

// Restart replay: the nonce cache is in memory, so the layer refuses a request
// issued before it was built.

/// Signs and sends one ListItems request at the clock's current time.
fn send_at(
    s: &Server,
    svc: &(impl Service<Request<Body>, Response = Response<Body>, Error = Infallible, Future: Send>
          + Clone),
    at: i64,
) -> Option<String> {
    s.clock.set(at);
    let signed = sealed_for(s, "acme.v1.Inventory", "ListItems", SERVER);
    let mut req = request(PATH, framed(MESSAGE));
    with_header(&mut req, &signed);
    grpc_status(&block_on(svc.clone().oneshot(req)).expect("infallible"))
}

#[test]
fn a_request_signed_before_the_layer_was_built_is_refused() {
    let s = server();
    // Signed at T0 and captured; the server restarts five seconds later.
    s.clock.set(T0);
    let captured = sealed_for(&s, "acme.v1.Inventory", "ListItems", SERVER);
    s.clock.set(T0 + 5);
    let svc = s.protected();
    let mut req = request(PATH, framed(MESSAGE));
    with_header(&mut req, &captured);
    let resp = block_on(svc.clone().oneshot(req)).expect("infallible");
    assert_eq!(grpc_status(&resp).as_deref(), Some("16"));
    assert_eq!(
        s.refusals(),
        ["IssuedBeforeStart"],
        "its own refusal, not Skew"
    );
    assert_eq!(s.handler_calls(), 0);

    // One signed after the restart is accepted.
    assert_eq!(send_at(&s, &svc, T0 + 6), None);
    assert_eq!(s.handler_calls(), 1);
}

#[test]
fn the_issued_before_boundary_is_strict() {
    let s = server();
    let svc = s.protected(); // built at T0
    assert_eq!(
        send_at(&s, &svc, T0 - 1).as_deref(),
        Some("16"),
        "one second before"
    );
    assert_eq!(s.refusals(), ["IssuedBeforeStart"]);
    assert_eq!(send_at(&s, &svc, T0), None, "the same second");
    assert_eq!(send_at(&s, &svc, T0 + 1), None, "one second after");
    assert_eq!(s.handler_calls(), 2);
}

#[test]
fn reject_issued_before_can_be_opted_out_with_the_epoch() {
    let s = server();
    let svc = s.layer().reject_issued_before(0).layer(s.handler());
    assert_eq!(
        send_at(&s, &svc, T0 - 20),
        None,
        "issued before construction"
    );
    assert!(s.refusals().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_server_streaming_response_ends_with_an_error_status_at_the_session_end() {
    let s = server();
    s.stream
        .lock()
        .unwrap()
        .extend([Bytes::from("one"), Bytes::from("two")]);
    let resp = s
        .client()
        .oneshot(request(WATCH, framed(MESSAGE)))
        .await
        .expect("infallible");
    assert_eq!(grpc_status(&resp), None, "the stream opened");
    let mut body = resp.into_body();

    let Poll::Ready(Some(Ok(frame))) = poll_once(&mut body) else {
        panic!("the first frame is ready")
    };
    assert_eq!(frame.into_data().expect("data").as_ref(), b"one");

    let ended = s.ended().expect("a server stream carries the marker");
    assert!(!ended.is_set(), "the stream is still open");

    // The session certificate ends here; the fake clock reaches it before the second frame.
    s.clock.set(T0 + SESSION_SECONDS);
    let Poll::Ready(Some(Ok(frame))) = poll_once(&mut body) else {
        panic!("the stream ends with a frame")
    };
    let trailers = frame
        .into_trailers()
        .expect("trailers, not the queued 'two'");
    assert_eq!(trailers.get("grpc-status").expect("a status"), "16");
    assert!(ended.is_set(), "the layer says why it ended the stream");
    assert!(poll_once(&mut body).is_ready_none(), "and then it is over");
}

#[tokio::test(start_paused = true)]
async fn an_idle_server_stream_still_ends_when_the_session_does() {
    let s = server();
    let resp = s
        .client()
        .oneshot(request(WATCH, framed(MESSAGE)))
        .await
        .expect("infallible");
    let mut body = resp.into_body();
    assert!(poll_once(&mut body).is_pending(), "nothing to send yet");

    let ended = s.ended().expect("a server stream carries the marker");

    // Time passes with no frames: the timer, not a poll of data, ends the stream.
    s.clock.set(T0 + SESSION_SECONDS);
    tokio::time::advance(std::time::Duration::from_secs(SESSION_SECONDS as u64)).await;
    let frame = body
        .frame()
        .await
        .expect("a final frame")
        .expect("not an error");
    let trailers = frame.into_trailers().expect("trailers");
    assert_eq!(trailers.get("grpc-status").expect("a status"), "16");
    assert!(ended.is_set());
}

#[tokio::test(start_paused = true)]
async fn a_stream_the_caller_drops_early_is_not_marked_ended() {
    let s = server();
    let resp = s
        .client()
        .oneshot(request(WATCH, framed(MESSAGE)))
        .await
        .expect("infallible");
    let ended = s.ended().expect("a server stream carries the marker");
    drop(resp);
    assert!(!ended.is_set());
}

#[tokio::test(start_paused = true)]
async fn a_stream_nobody_reads_is_marked_ended_when_dropped_after_the_session() {
    let s = server();
    let resp = s
        .client()
        .oneshot(request(WATCH, framed(MESSAGE)))
        .await
        .expect("infallible");
    let ended = s.ended().expect("a server stream carries the marker");
    s.clock.set(T0 + SESSION_SECONDS);
    assert!(!ended.is_set(), "nothing has polled it");
    drop(resp);
    assert!(ended.is_set());
}

#[tokio::test(start_paused = true)]
async fn a_unary_response_is_not_cut_at_the_session_end() {
    let s = server();
    s.stream.lock().unwrap().push_back(Bytes::from("late"));
    let resp = s
        .client()
        .oneshot(request(PATH, framed(MESSAGE)))
        .await
        .expect("infallible");
    assert!(s.ended().is_none(), "a unary call carries no marker");
    let mut body = resp.into_body();
    s.clock.set(T0 + SESSION_SECONDS + 10);
    let Poll::Ready(Some(Ok(frame))) = poll_once(&mut body) else {
        panic!("a unary body is the handler's, untouched")
    };
    assert_eq!(frame.into_data().expect("data").as_ref(), b"late");
}

trait PollExt {
    fn is_ready_none(&self) -> bool;
}

impl<T> PollExt for Poll<Option<T>> {
    fn is_ready_none(&self) -> bool {
        matches!(self, Poll::Ready(None))
    }
}

// The body limit is the caller's: 4 MiB is only this layer's default.

#[test]
fn the_server_layer_default_refuses_a_body_over_4_mib() {
    let s = server();
    let big = vec![0u8; MAX_BODY_BYTES + 1];
    let audience = crate::audience_for("acme.v1.Inventory", "ListItems", SERVER);
    let signed = seal_request(&s.signer, &audience, BODY_TYPE, &big).expect("sealing");
    let mut req = request(PATH, framed(&big));
    with_header(&mut req, &signed);
    let resp = block_on(s.protected().oneshot(req)).expect("infallible");
    assert_eq!(grpc_status(&resp).as_deref(), Some("8"));
    assert_eq!(s.handler_calls(), 0);
    assert_eq!(
        s.refusals(),
        vec![format!(
            "BodyTooLarge {{ len: {}, max: {} }}",
            MAX_BODY_BYTES + 1,
            MAX_BODY_BYTES
        )]
    );
}

#[test]
fn a_server_limit_the_service_sets_replaces_the_default() {
    let s = server();
    let message = vec![1u8; 200];
    let audience = crate::audience_for("acme.v1.Inventory", "ListItems", SERVER);
    let signed = seal_request(&s.signer, &audience, BODY_TYPE, &message).expect("sealing");

    let mut req = request(PATH, framed(&message));
    with_header(&mut req, &signed);
    let small = s.layer().max_body(Some(100)).layer(s.handler());
    let resp = block_on(small.oneshot(req)).expect("infallible");
    assert_eq!(grpc_status(&resp).as_deref(), Some("8"), "over its 100");
    assert_eq!(s.handler_calls(), 0);

    let mut req = request(PATH, framed(&message));
    with_header(&mut req, &signed);
    let roomy = s.layer().max_body(Some(1000)).layer(s.handler());
    let resp = block_on(roomy.oneshot(req)).expect("infallible");
    assert_eq!(grpc_status(&resp), None, "under its 1000");
}

#[test]
fn a_service_can_lift_the_server_limit_with_none() {
    let s = server();
    let big = vec![4u8; MAX_BODY_BYTES + 1];
    let client = SignRequests::new(s.signer.clone(), SERVER, body_type_of)
        .max_body(None)
        .layer(s.layer().max_body(None).layer(s.handler()));
    let resp = block_on(client.oneshot(request(PATH, framed(&big)))).expect("infallible");
    assert_eq!(grpc_status(&resp), None, "{:?}", s.refusals());
    assert_eq!(s.handler_calls(), 1);
}

#[test]
fn the_client_limit_is_configurable_and_refuses_before_sending() {
    let s = server();
    let message = vec![1u8; 200];
    let client = SignRequests::new(s.signer.clone(), SERVER, body_type_of)
        .max_body(Some(100))
        .layer(s.protected());
    let resp = block_on(client.oneshot(request(PATH, framed(&message)))).expect("infallible");
    assert_eq!(grpc_status(&resp).as_deref(), Some("8"));
    assert_eq!(s.handler_calls(), 0);
    assert!(s.refusals().is_empty(), "it never reached the server layer");

    // The default client limit is still 4 MiB.
    let big = vec![0u8; MAX_BODY_BYTES + 1];
    let resp = block_on(s.client().oneshot(request(PATH, framed(&big)))).expect("infallible");
    assert_eq!(grpc_status(&resp).as_deref(), Some("8"));
}

fn ts(seconds: i64, nanos: i32) -> Timestamp {
    Timestamp { seconds, nanos }
}

/// Records the instant each lookup was made at.
struct SpyDevices {
    device: PublicKey,
    seen: Mutex<Vec<Timestamp>>,
}

#[async_trait::async_trait]
impl TrustedDevices for SpyDevices {
    async fn devices_for(
        &self,
        _genesis: &PublicKey,
        at: Timestamp,
    ) -> Result<Vec<PublicKey>, LookupError> {
        self.seen.lock().expect("lock").push(at);
        Ok(vec![self.device.clone()])
    }
}

#[tokio::test]
async fn verifier_passes_real_nanoseconds_to_lookup() {
    let clock = FakeClock::new(T0);
    clock.set_at(ts(T0, 123_456_789));
    let principal = TestPrincipal::new();
    let spy = Arc::new(SpyDevices {
        device: principal.device_key(),
        seen: Mutex::new(Vec::new()),
    });
    let signer = principal.signer(clock.clone());
    let audience = audience_for("acme.v1.Inventory", "ListItems", SERVER);
    let signed = seal_request(&signer, &audience, BODY_TYPE, MESSAGE).expect("sealing");
    let verifier = Verifier::new(spy.clone(), ClockTolerance::default(), NonceCaps::default());
    verifier
        .open_signed_request(&signed, &audience, BODY_TYPE, MESSAGE, None, clock.now(), 0)
        .await
        .expect("accepted");
    assert_eq!(*spy.seen.lock().expect("lock"), vec![ts(T0, 123_456_789)]);
}

#[tokio::test]
async fn layer_refuses_request_after_mid_second_revocation() {
    let clock = FakeClock::new(T0);
    let principal = TestPrincipal::new();
    let devices = Arc::new(RecordDevices::new());
    devices.put(
        &principal.genesis,
        vec![KeyRecord {
            scheme: 3,
            purpose: 2,
            public_key: principal.device_key(),
            issued_at: Some(ts(T0 - 10, 0)),
            not_after: None,
            revoked_at: Some(ts(T0, 500_000_000)),
        }],
    );
    let signer = Arc::new(principal.signer(clock.clone()));
    let reached = Arc::new(Mutex::new(0u32));
    let handler = {
        let reached = reached.clone();
        service_fn(move |_req: Request<Body>| {
            let reached = reached.clone();
            async move {
                *reached.lock().expect("lock") += 1;
                Ok::<_, Infallible>(Response::new(Body::empty()))
            }
        })
    };
    let verifier = Arc::new(Verifier::new(
        devices,
        ClockTolerance::default(),
        NonceCaps::default(),
    ));
    let dyn_clock: Arc<dyn Clock> = clock.clone();
    let layer = RequestAuthLayer::new(
        verifier,
        dyn_clock,
        SERVER,
        body_type_of,
        |path: &str| path == HEALTH,
        crate::grpc::default_reject,
    );
    let client = SignRequests::new(signer, SERVER, body_type_of).layer(layer.layer(handler));

    clock.set_at(ts(T0, 700_000_000));
    let resp = client
        .clone()
        .oneshot(request(PATH, framed(MESSAGE)))
        .await
        .expect("infallible");
    assert_eq!(grpc_status(&resp).as_deref(), Some("16"), "UNAUTHENTICATED");
    assert_eq!(
        resp.headers()
            .get("x-error-code")
            .expect("coded")
            .to_str()
            .unwrap(),
        "identity.request_auth.unknown_author"
    );
    assert_eq!(*reached.lock().expect("lock"), 0);

    clock.set_at(ts(T0, 300_000_000));
    let resp = client
        .oneshot(request(PATH, framed(MESSAGE)))
        .await
        .expect("infallible");
    assert_eq!(grpc_status(&resp), None, "accepted before the revocation");
    assert_eq!(*reached.lock().expect("lock"), 1);
}

#[test]
fn lookup_unavailable_is_unavailable() {
    let s = server();
    s.devices.set_unavailable(true);
    let client = SignRequests::new(s.signer.clone(), SERVER, body_type_of).layer(s.protected());
    let resp = block_on(client.oneshot(request(PATH, framed(MESSAGE)))).expect("infallible");
    assert_eq!(grpc_status(&resp).as_deref(), Some("14"), "UNAVAILABLE");
}

// Task 13: Clone layer, caller(), caller extension, nonce order, one body limit.

#[derive(Clone, Debug, PartialEq)]
struct Tag(String);

fn error_code(resp: &Response<Body>) -> String {
    resp.headers()
        .get("x-error-code")
        .expect("x-error-code")
        .to_str()
        .unwrap()
        .to_owned()
}

fn signed_request(s: &Server, message: &[u8]) -> Request<Body> {
    let audience = audience_for("acme.v1.Inventory", "ListItems", SERVER);
    let signed = seal_request(&s.signer, &audience, BODY_TYPE, message).expect("sealing");
    let mut req = request(PATH, framed(message));
    with_header(&mut req, &signed);
    req
}

fn layer_over(
    s: &Server,
    verifier: Arc<Verifier<Arc<StaticDevices>>>,
) -> RequestAuthLayer<Arc<StaticDevices>> {
    let clock: Arc<dyn Clock> = s.clock.clone();
    RequestAuthLayer::new(
        verifier,
        clock,
        SERVER,
        body_type_of,
        |path: &str| path == HEALTH,
        crate::grpc::default_reject,
    )
    .method_kinds(kind_of)
}

#[tokio::test]
async fn request_auth_layer_clone_shares_nonce_cache() {
    let s = server();
    let original = s.layer();
    let cloned = original.clone();
    let first = original.layer(s.handler());
    let second = cloned.layer(s.handler());
    let audience = audience_for("acme.v1.Inventory", "ListItems", SERVER);
    let signed = seal_request(&s.signer, &audience, BODY_TYPE, MESSAGE).expect("sealing");

    let mut req = request(PATH, framed(MESSAGE));
    with_header(&mut req, &signed);
    let resp = first.oneshot(req).await.expect("infallible");
    assert_eq!(grpc_status(&resp), None, "accepted by the original");

    let mut again = request(PATH, framed(MESSAGE));
    with_header(&mut again, &signed);
    let resp = second.oneshot(again).await.expect("infallible");
    assert_eq!(grpc_status(&resp).as_deref(), Some("16"));
    assert_eq!(s.refusals(), ["Replayed"]);
}

#[tokio::test]
async fn caller_extension_inserted() {
    let s = server();
    let seen: Arc<Mutex<Option<(Tag, PrincipalId)>>> = Arc::new(Mutex::new(None));
    let handler = {
        let seen = seen.clone();
        service_fn(move |req: Request<Body>| {
            let seen = seen.clone();
            async move {
                let tag = req.extensions().get::<Tag>().cloned();
                let caller = req
                    .extensions()
                    .get::<VerifiedCaller>()
                    .map(|c| c.principal().clone());
                *seen.lock().expect("lock") = tag.zip(caller);
                Ok::<_, Infallible>(Response::new(Body::empty()))
            }
        })
    };
    let svc = s
        .layer()
        .caller_extension(|c| Tag(c.principal().to_string()))
        .layer(handler);
    let resp = svc
        .oneshot(signed_request(&s, MESSAGE))
        .await
        .expect("infallible");
    assert_eq!(grpc_status(&resp), None, "accepted");
    let (tag, principal) = seen
        .lock()
        .unwrap()
        .clone()
        .expect("tag and caller inserted");
    assert_eq!(tag, Tag(principal.to_string()));
    assert_eq!(principal, PrincipalId::from_genesis(s.genesis.clone()));
}

#[test]
fn caller_without_layer_is_no_caller() {
    let request = tonic::Request::new(());
    let status = crate::grpc::caller(&request).expect_err("no caller");
    assert_eq!(status.code(), tonic::Code::Unauthenticated);
    assert_eq!(
        status
            .metadata()
            .get("x-error-code")
            .expect("coded")
            .to_str()
            .unwrap(),
        "identity.request_auth.no_caller"
    );
}

#[tokio::test]
async fn issued_before_start_does_not_consume_nonce() {
    let s = server_with(NonceCaps {
        per_key: 1,
        total: 1,
    });
    let verifier = Arc::new(Verifier::new(
        s.devices.clone(),
        ClockTolerance::default(),
        s.caps,
    ));
    let strict = layer_over(&s, verifier.clone())
        .reject_issued_before(T0 + 1)
        .layer(s.handler());
    let resp = strict
        .oneshot(signed_request(&s, MESSAGE))
        .await
        .expect("infallible");
    assert_eq!(
        grpc_status(&resp).as_deref(),
        Some("16"),
        "IssuedBeforeStart"
    );
    assert_eq!(s.handler_calls(), 0);

    let open = layer_over(&s, verifier)
        .reject_issued_before(0)
        .layer(s.handler());
    let resp = open
        .oneshot(signed_request(&s, MESSAGE))
        .await
        .expect("infallible");
    assert_eq!(
        grpc_status(&resp),
        None,
        "no Busy: the refused request took no slot"
    );
    assert_eq!(s.handler_calls(), 1);
}

#[tokio::test]
async fn body_limit_single_boundary() {
    let s = server();
    let counting = Arc::new(CountingDevices {
        inner: s.devices.clone(),
        lookups: Mutex::new(0),
    });
    let clock: Arc<dyn Clock> = s.clock.clone();
    let layer = RequestAuthLayer::new(
        Arc::new(Verifier::new(
            counting.clone(),
            ClockTolerance::default(),
            NonceCaps::default(),
        )),
        clock,
        SERVER,
        body_type_of,
        |path: &str| path == HEALTH,
        crate::grpc::default_reject,
    )
    .method_kinds(kind_of)
    .max_body(Some(100));
    let server_svc = layer.layer(s.handler());
    let client = SignRequests::new(s.signer.clone(), SERVER, body_type_of)
        .method_kinds(kind_of)
        .max_body(Some(100))
        .layer(server_svc.clone());

    // 100-byte message: accepted by the client and the server.
    let ok = vec![7u8; 100];
    let resp = client
        .clone()
        .oneshot(request(PATH, framed(&ok)))
        .await
        .expect("infallible");
    assert_eq!(grpc_status(&resp), None, "100 accepted");
    assert_eq!(s.handler_calls(), 1);
    let lookups_after_ok = *counting.lookups.lock().unwrap();

    // 101 bytes: the client refuses.
    let big = vec![7u8; 101];
    let resp = client
        .oneshot(request(PATH, framed(&big)))
        .await
        .expect("infallible");
    assert_eq!(grpc_status(&resp).as_deref(), Some("8"));
    assert_eq!(error_code(&resp), "identity.request_auth.body_too_large");

    // 101 bytes straight to the server: refused before any lookup.
    let resp = server_svc
        .oneshot(signed_request(&s, &big))
        .await
        .expect("infallible");
    assert_eq!(grpc_status(&resp).as_deref(), Some("8"));
    assert_eq!(error_code(&resp), "identity.request_auth.body_too_large");
    assert_eq!(s.handler_calls(), 1);
    assert_eq!(
        *counting.lookups.lock().unwrap(),
        lookups_after_ok,
        "no lookup for the over-limit body"
    );
}

/// Counts lookups made through it.
struct CountingDevices {
    inner: Arc<StaticDevices>,
    lookups: Mutex<u32>,
}

#[async_trait::async_trait]
impl TrustedDevices for CountingDevices {
    async fn devices_for(
        &self,
        genesis: &PublicKey,
        at: Timestamp,
    ) -> Result<Vec<PublicKey>, LookupError> {
        *self.lookups.lock().unwrap() += 1;
        self.inner.devices_for(genesis, at).await
    }
}
