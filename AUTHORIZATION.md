# API authorization

Every request requires a bearer token and an explicit permission for both the
requested operation and its Active Directory targets. Configure principals with
the `AD_API_AUTHZ` environment variable. When the variable is absent, malformed,
or grants no matching permission, requests cannot reach an AD command.

Provision each token as an independently generated secret containing at least
32 random bytes. Put only its lowercase SHA-256 hex digest in configuration,
send the original secret as `Authorization: Bearer <token>`, and protect the
connection with TLS or a mutually authenticated private service channel.

The configuration is a JSON object with a `principals` array:

```json
{
  "principals": [
    {
      "id": "workday-photo-sync",
      "tokenSha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      "permissions": [
        {
          "operation": "set-photo",
          "resources": {
            "user": ["jsmith", "adoe"]
          }
        }
      ]
    },
    {
      "id": "sales-directory-reader",
      "tokenSha256": "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
      "permissions": [
        {
          "operation": "list-users",
          "resources": {
            "ou": ["OU=Sales,DC=domain,DC=local"]
          }
        }
      ]
    }
  ]
}
```

Resource matching is case-insensitive and otherwise exact. The special value
`"*"` grants every value of that resource type and should be reserved for
principals that genuinely need that scope. Permissions do not imply other
operations: for example, `update-user` does not grant `reset-password`, and
`get-user` does not grant either directory-wide read operation.

| Operation | Required resource allowlists |
| --- | --- |
| `create-user` | `user`, `ou` |
| `set-photo` | `user` |
| `update-user` | `user` |
| `reset-password` | `user` |
| `enable-user` | `user` |
| `disable-user` | `user` |
| `delete-user` | `user` |
| `add-to-group` | `user`, `group` |
| `remove-from-group` | `user`, `group` |
| `get-user` | `user` |
| `list-users` | `ou` |
| `search-users` | `directory` (use the exact value `domain`) |
| `get-groups` | `user` |
| `get-group-members` | `group` |
| `check-user` | `user` |

Treat password reset, deletion, privileged-group membership, wildcard resource
grants, and the `search-users` domain scope as separate privileged permissions.
Use a different principal and token for each calling service, grant only its
required operations and targets, and retain the service identity's existing
least-privilege AD delegation as a second boundary.
