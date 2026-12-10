#!/usr/bin/env python3
"""A scripted stand-in for the Anthropic Messages API (Claude Code tests).

Usage: fixture_anthropic.py [PORT]  (0: pick one); prints the port.
POST /v1/messages: a prompt containing RUN_TOOL gets a Bash tool call
(`echo made-by-claude > $HOME/claude-made`); a tool result gets a final
text echoing it; anything else gets "Hello from the mock". Streams SSE
when asked. Requests are logged to stderr.
"""
import http.server, json, sys

TOOL_CMD = "echo made-by-claude > $HOME/claude-made && uname -sr"


def reply(req):
    users = [m for m in req.get("messages", []) if m.get("role") == "user"]
    last = users[-1] if users else {}
    content = last.get("content", "")
    blocks = content if isinstance(content, list) else [{"type": "text", "text": content}]
    results = [b for b in blocks if b.get("type") == "tool_result"]
    text = " ".join(b.get("text", "") for b in blocks if b.get("type") == "text")
    if results:
        out = results[0].get("content", "")
        if isinstance(out, list):
            out = " ".join(c.get("text", "") for c in out if isinstance(c, dict))
        return [{"type": "text", "text": "Tool said: %s" % out.strip()}], "end_turn"
    if "RUN_TOOL" in text and req.get("tools"):
        return [{"type": "tool_use", "id": "toolu_mock1", "name": "Bash",
                 "input": {"command": TOOL_CMD, "description": "make a file"}}], "tool_use"
    return [{"type": "text", "text": "Hello from the mock"}], "end_turn"


class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *a):
        sys.stderr.write("mock: " + fmt % a + "\n")

    def send(self, code, body, ctype="application/json"):
        b = body.encode()
        self.send_response(code)
        self.send_header("content-type", ctype)
        self.send_header("content-length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        self.send(404, json.dumps({"type": "error", "error": {"type": "not_found_error", "message": "no"}}))

    def do_HEAD(self):
        self.send(200, "")

    def do_POST(self):
        n = int(self.headers.get("content-length", 0))
        raw = self.rfile.read(n)
        if not self.path.startswith("/v1/messages"):
            self.send(404, json.dumps({"type": "error", "error": {"type": "not_found_error", "message": "no"}}))
            return
        req = json.loads(raw or b"{}")
        if self.path.startswith("/v1/messages/count_tokens"):
            self.send(200, json.dumps({"input_tokens": 10}))
            return
        blocks, stop = reply(req)
        model = req.get("model", "claude-mock")
        usage = {"input_tokens": 10, "output_tokens": 5}
        msg = {"id": "msg_mock", "type": "message", "role": "assistant", "model": model,
               "content": blocks, "stop_reason": stop, "stop_sequence": None, "usage": usage}
        if not req.get("stream"):
            self.send(200, json.dumps(msg))
            return
        ev = []
        start = dict(msg, content=[], stop_reason=None)
        ev.append(("message_start", {"type": "message_start", "message": start}))
        for i, b in enumerate(blocks):
            if b["type"] == "text":
                ev.append(("content_block_start", {"type": "content_block_start", "index": i,
                                                   "content_block": {"type": "text", "text": ""}}))
                ev.append(("content_block_delta", {"type": "content_block_delta", "index": i,
                                                   "delta": {"type": "text_delta", "text": b["text"]}}))
            else:
                ev.append(("content_block_start", {"type": "content_block_start", "index": i,
                                                   "content_block": dict(b, input={})}))
                ev.append(("content_block_delta", {"type": "content_block_delta", "index": i,
                                                   "delta": {"type": "input_json_delta",
                                                             "partial_json": json.dumps(b["input"])}}))
            ev.append(("content_block_stop", {"type": "content_block_stop", "index": i}))
        ev.append(("message_delta", {"type": "message_delta", "delta": {"stop_reason": stop, "stop_sequence": None},
                                     "usage": {"output_tokens": 5}}))
        ev.append(("message_stop", {"type": "message_stop"}))
        body = "".join("event: %s\ndata: %s\n\n" % (e, json.dumps(d)) for e, d in ev)
        self.send(200, body, "text/event-stream")


if __name__ == "__main__":
    s = http.server.ThreadingHTTPServer(("0.0.0.0", int(sys.argv[1]) if len(sys.argv) > 1 else 0), H)
    print(s.server_address[1], flush=True)
    s.serve_forever()
