# identity-request-signer

A local signing helper: it holds a device key and signs gRPC requests for a
caller over a unix socket. Run it with `identity-request-signer --config PATH`.

## Config

A TOML file with `identity_dir`, `expected_principal`, `socket`, optional
`server_id`, `refuse_principals`, and limits (`max_body`, `max_line_bytes`,
`read_timeout_secs`). Unknown keys are refused.

### `[storage_policy]`

The signer has no opinion about OS users and key storage unless the config
asks for one. The optional `[storage_policy]` table turns checks on; absent
means every flag is off:

```toml
[storage_policy]
refuse_symlinks = true               # config, identity dir/files, socket dir reached through a symlink
refuse_group_or_other_access = true  # group/other mode bits on the config, identity dir/files, socket dir
refuse_other_owner = true            # the config, identity dir/files or socket dir is owned by another user
refuse_running_as_root = true        # refuse to start as euid 0
```

Notes:

- The flags that apply to the config file itself (symlink, mode, owner) are read
  from that file. A config that others can write can therefore switch its own
  checks off: this guards against accidents, not against someone who can write the
  config.
- The socket is always created 0600 and checked after bind, and the signer never
  signs with the principal's root key (`root_key`), under every policy.
- A non-socket at the socket path is never removed, and the socket parent must be
  a directory, under every policy.
- On some BSD-derived systems connect ignores the socket's mode, so a 0700 parent
  directory is the portable guard. A parent that is group- or other-writable
  without the sticky bit lets another user replace the socket: they could capture
  requests but cannot sign. On shared hosts set `refuse_group_or_other_access = true`.
