# Remote SSH Manager (`deify.remote-ssh`)

Optional `tier: isolated` plugin evicted from `tools/environments/ssh.py` for managing external remote servers (separate from the local Go VPS Host Broker).

- Registers `terminal_env` provider `"ssh"`, `remote_ssh_list_targets`, `remote_ssh_exec`, and a declarative UI status slot.
- Receives only its approved `PLUGIN_SSH_TARGETS` secret; zero access to local host broker or LLM keys.
