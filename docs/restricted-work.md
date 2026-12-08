# Restricted work

Some work must not be reachable from your personal environment: client data under contract, employer code with confidentiality requirements, regulated datasets. AREI's ordinary trust zones cannot provide that, because every agent runs as you with your files, network and credentials. So AREI treats restricted work differently: it **fails closed**.

## What "restricted" means in AREI

A project is restricted when

- its zone has `classification: restricted`, or
- one of its profiles sets `restricted: true` (the bundled `restricted` profile does).

For a restricted project AREI:

1. configures **no** MCP servers, hooks or credentials in any client, and removes entries it previously owned there;
2. reports the project as `restricted-unsupported` in `arei plan` and `arei doctor`;
3. refuses `arei run -- <command>` from inside the project (exit 6) unless the zone's isolation backend verifies. There is no fallback to unrestricted execution.

AREI does not stop you from starting an agent in that directory by other means. It just will not configure or launch one there.

## The `os-user` backend

The only supported isolation backend is a dedicated operating-system account. The operating system then enforces what that account can read, and the agent gets none of your personal credentials, because none are configured for that account.

```yaml
# policies/trust-zones.yaml in the configuration of the dedicated account
zones:
  client-x:
    classification: restricted
    paths: ["${HOME}/work/client-x"]
    memory_visibility: [client-x]
    isolation:
      backend: os-user
      user: clientx                     # the account restricted work must run as
      protected_paths:                  # the personal account's sensitive paths
        - /Users/you                    # its home directory (macOS)
        # - /home/you                   # (Linux)
```

`arei run` verifies, immediately before launching, that

- the current OS account is exactly `isolation.user`, and
- none of `protected_paths` is readable from it (checked with `access(2)`, which applies the real permission rules).

`protected_paths` must be listed explicitly because the restricted account's own configuration cannot know where the personal account keeps its files. Any failed check refuses the launch and names the problem.

### Setting up the account

macOS:

1. System Settings → Users & Groups → add a *Standard* user, for example `clientx`.
2. Make your own home directory private: `chmod 700 ~` (the macOS default for new accounts).
3. Log in as `clientx` (or use `su - clientx` in a terminal), install the clients and AREI there, and create its own configuration and vault with `arei init --with-vault`. Use credentials issued for that work only.
4. Add the restricted zone with the `isolation` block above, then `arei run -- claude` (or `codex`) from the project directory.

Linux: create the account with `sudo adduser clientx`, make sure your home directory is `0700`, then continue as on macOS.

### Platform support

| Platform | `os-user` backend |
|---|---|
| macOS | Supported |
| Linux | Supported |
| Windows (native) | **Unsupported, fails closed.** `access()` does not evaluate Windows ACLs, so AREI cannot verify that the personal account's files are unreadable. Use a separate Windows account and launch clients there yourself. |
| WSL | Behaves like Linux inside the distribution. Windows drives mounted under `/mnt` follow Windows permissions and are not covered by the check. |

## What the backend does not cover

- **Network:** the dedicated account can reach the same networks as you. Use a firewall or network policy if the work requires it.
- **Shared locations:** world-readable files outside `protected_paths` (shared folders, `/tmp`, other users' public files) remain readable. List every sensitive location.
- **Remote services:** MCP servers and model providers configured for the dedicated account receive what its agents send them. Choose them for that work.
- **Root:** an administrator, or a process with elevated rights, can read everything.

## Guarded zones are different

A `guarded` zone keeps full access and adds accident guards (blocked MCP servers and commands). It is suitable for keeping personal compute and personal services out of work repositories by mistake. It is **not** suitable for restricted work, and AREI labels it as such in every place it appears. To move a guarded zone to restricted execution, change `classification: guarded` to `classification: restricted` and add the `isolation` block in the dedicated account's configuration.
