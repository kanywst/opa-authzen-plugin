# The README demo. Render with demo/render.sh (vhs v0.12.1); the theme and
# shared settings come from demo/style/. Set lines go first: vhs ignores a
# Set that comes after any other command.
Set Width 1280
Set Height 720
Require go
Require curl

# Build and start the plugin out of sight. The marker is split with quotes so
# it only appears in the command's output, never in the typed line, or Wait
# would match the moment it was typed. A failed setup never prints it, so the
# render fails.
Hide
Type `source demo/setup.sh && echo "SETUP""_OK"`
Enter
Wait+Screen@300s /SETUP_OK/
Type "clear"
Enter
Sleep 300ms
Show

# The policy OPA is running: deny by default, admins may do anything, any
# authenticated user may read.
Type "head -12 policy.rego"
Sleep 400ms
Enter
Wait
Sleep 3s

# OPA itself answers the AuthZEN evaluation endpoint: bob may not delete.
Type@15ms `curl -s localhost:8181/access/v1/evaluation -H 'Content-Type: application/json' \`
Enter
Type@15ms `  -d '{"subject":{"type":"user","id":"bob"},"action":{"name":"delete"},"resource":{"type":"document","id":"doc-1"}}'`
Sleep 400ms
Enter
Wait
Sleep 2s

# The same request from an admin is allowed.
Type@15ms `curl -s localhost:8181/access/v1/evaluation -H 'Content-Type: application/json' \`
Enter
Type@15ms `  -d '{"subject":{"type":"user","id":"alice","properties":{"role":"admin"}},`
Enter
Type@15ms `       "action":{"name":"delete"},"resource":{"type":"document","id":"doc-1"}}'`
Sleep 400ms
Enter
Wait
Sleep 2s

# Action search (AuthZEN Section 8.3): what may bob do on doc-1?
Type@15ms `curl -s localhost:8181/access/v1/search/action -H 'Content-Type: application/json' \`
Enter
Type@15ms `  -d '{"subject":{"type":"user","id":"bob"},"resource":{"type":"document","id":"doc-1"}}'`
Sleep 400ms
Enter
Wait
Sleep 4s

Hide
Type "demo_cleanup"
Enter
