# ChatGPT Developer Mode Notes

Use the generated MCP URL from `/etc/mcp-shell.env`:

```bash
sudo awk -F= '/^MCP_PUBLIC_URL=/{print $2}' /etc/mcp-shell.env
```

In ChatGPT web:

1. Enable Developer Mode under app settings.
2. Create a new app from the generated MCP URL.
3. Choose OAuth.
4. Authorize with the password in `/var/lib/mcp-shell/admin_password`.
5. Refresh the app if tools change.

Expected tools:

- `server_status`
- `read_text_file`
- `write_text_file`
- `root_shell`
- `root_job_start`
- `root_job_status`
- `root_job_output`
- `root_job_stop`
- `root_job_list`

For long installs and downloads, prefer `root_job_start`, then poll with `root_job_status` and `root_job_output`.

