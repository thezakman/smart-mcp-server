# Smart Burp MCP skill

[`burp-mcp/`](burp-mcp/SKILL.md) is a portable Codex skill for operating a connected Smart Burp MCP server. It covers captured-traffic analysis, native IDs, Repeater and Organizer navigation, Collaborator polling, authorized active operations, and optional screenshot evidence.

## Install in Codex

From the repository root:

```sh
skill_root="${CODEX_HOME:-$HOME/.codex}/skills"
mkdir -p "$skill_root"
if [ -e "$skill_root/burp-mcp" ]; then
  echo "The burp-mcp skill already exists; compare and update it instead of overwriting it."
else
  cp -R skills/burp-mcp "$skill_root/burp-mcp"
fi
```

Start a new session if the skill does not appear in the catalog. Invoke it explicitly with `$burp-mcp` when needed, for example:

> Use $burp-mcp to locate highlighted requests and compare their responses without resending traffic.

When updating an existing installation, compare it with `skills/burp-mcp/` and preserve local customizations. Do not copy the folder into an existing folder with the same name, which would create an extra nested `burp-mcp/` level.

Installing the skill does **not** install, launch, or connect the MCP server. Configure Smart Burp MCP using the [main README](../README.md). The `mcp-screenshot` companion is optional and is needed only for requested image capture workflows. A connected client's live tool catalog and schemas remain authoritative; changing these files does not update an already loaded Burp extension.

## Other clients

Copy the entire `burp-mcp/` folder to the skills directory supported by the client. `SKILL.md` and `references/` contain the portable instructions. `agents/openai.yaml` contains Codex-specific interface metadata. MCP provider prefixes may differ between clients.
