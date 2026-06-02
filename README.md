# MCP SuperBloom

OAuth-protected remote MCP server for ChatGPT Developer Mode. It exposes root shell tools for a disposable VM:

- `root_shell`: short arbitrary `/bin/bash -lc` command as root.
- `root_job_start`: long-running arbitrary root job.
- `root_job_status`, `root_job_output`, `root_job_list`: read-only job polling/log tools.
- `root_job_stop`: stop a root job process group.
- Small workspace file helpers under `/home/crymath/mcp-workspace`.

The deployment uses Caddy for public HTTPS and `sslip.io` by default, so a separate DNS provider is not required.

## Deploy

Install Ansible on the control machine, then run:

```bash
cd /home/crymath/mcp-superbloom/ansible
ansible-playbook deploy.yml
```

For a remote host, edit `ansible/inventory.example.ini` or pass your own inventory:

```bash
ansible-playbook -i inventory.ini deploy.yml
```

By default the playbook:

- installs `nodejs`, `npm`, `caddy`, `curl`, and `openssl`;
- deploys the app to `/opt/mcp-shell`;
- stores persistent state under `/var/lib/mcp-shell`;
- generates a secret MCP path and OAuth admin password if absent;
- detects public IPv4 and creates `mcp-superbloom-<ip-with-dashes>.sslip.io`;
- writes `/etc/caddy/Caddyfile`, `/etc/mcp-shell.env`, and `mcp-shell.service`;
- enables and starts `caddy` and `mcp-shell`.

Override the generated domain:

```bash
ansible-playbook deploy.yml -e mcp_domain=mcp.example.com -e mcp_caddy_email=admin@example.com
```

Override the public IPv4 used for `sslip.io`:

```bash
ansible-playbook deploy.yml -e mcp_public_ipv4=158.160.192.224
```

## ChatGPT Setup

After deployment, the play recap prints the public MCP URL. You can also read it on the host:

```bash
sudo awk -F= '/^MCP_PUBLIC_URL=/{print $2}' /etc/mcp-shell.env
```

Create a ChatGPT Developer Mode app with that URL and choose OAuth. During authorization, enter:

```bash
sudo cat /var/lib/mcp-shell/admin_password
```

## Operations

Restart after code changes:

```bash
node --check /opt/mcp-shell/server.js
sudo systemctl restart mcp-shell
sudo journalctl -u mcp-shell -f
```

Read job logs:

```bash
sudo ls -la /var/lib/mcp-shell/jobs
```

Persistent files:

- `/var/lib/mcp-shell/auth.json`: OAuth clients/tokens.
- `/var/lib/mcp-shell/secret_path`: generated MCP URL suffix.
- `/var/lib/mcp-shell/admin_password`: generated OAuth admin password.
- `/var/lib/mcp-shell/jobs`: background job metadata and logs.

Running jobs do not survive a VM reboot, but their logs and metadata do.

