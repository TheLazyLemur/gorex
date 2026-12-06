//go:build darwin || freebsd || linux || windows

package rex

import (
	"encoding/json"
	"fmt"
	"strings"
)

// llmsText is GoRex's reference of its API, as Markdown, made from the
// methods it has and the creators cs, for GET /llms.txt.
func llmsText(cs []*blockCreator) string {
	help := helpAll(cs)
	var b strings.Builder
	fmt.Fprintf(&b, `# GoRex API

> GoRex's session server speaks Rex's API, revision %d: how to reach it, and
> every method it has.

The server keeps terminals running whether or not an app shows them. It
answers on its Unix socket, where any host name does in a URL.

| Endpoint | What it serves |
| --- | --- |
| `+"`GET /api/control`"+` | The control connection: a WebSocket of subprotocol `+"`%s`"+` that carries method calls and events. |
| `+"`GET /api/data`"+` | Data connections: WebSockets of subprotocol `+"`%s`"+`, each streaming one block's output. |
| `+"`GET /api/help`"+` | Every method, as JSON with its schemas, as `+"`help.all`"+` answers. |
| `+"`GET /llms.txt`"+` | This page. |

## The control connection

Send a `+"`hello`"+` within %d seconds, with `+"`api_revision`"+` %d; the server answers
with a `+"`welcome`"+` naming the client, a reconnect token and the revision the
connection uses, or closes with 1008 when it shares no revision with the
client. The server speaks revisions %d to %d, and gives a client of an older
revision every message in that revision's shapes. Then send requests,
`+"`{\"type\": \"request\", \"id\", \"method\", \"payload\"}`"+`, each answered by a response of
the same `+"`id`"+`, with `+"`payload`"+` or `+"`error`"+` (`+"`code`"+`, `+"`message`"+`, `+"`status`"+`), and a
`+"`seq`"+`: the number of the last event the connection was sent before the
request ran. Events, `+"`{\"type\": \"event\", \"seq\", \"payload\"}`"+`, are numbered from 1.
A message is at most %d bytes.

## Data connections

Call `+"`data.connect`"+` for a ticket, open `+"`/api/data`"+`, and send a HELLO: `+"`0x01`"+` and
the ticket's 16 bytes. The server answers with a WELCOME (`+"`0x81`"+`, a reconnect
token, the time a dropped stream waits, and a nonce) or a REJECT (`+"`0x82`"+` and a
reason). The stream then starts with the terminal's screen and carries
the server's messages as `+"`ESC _ rex1;<nonce>;<json> ESC \\`"+`. Resume a dropped
stream with a RESUME: `+"`0x02`"+`, the token, and the count of bytes received.
Type with `+"`com.superlogical.terminal.write`"+`; nothing the client sends on a data
connection reaches the terminal.

## Methods

`, apiRevision, controlProtocol, terminalProtocol, int(helloTimeout.Seconds()), apiRevision, apiMinRevision, apiRevision, maxMessageBytes)
	for _, m := range help.Methods {
		fmt.Fprintf(&b, "### `%s`\n\n%s\n\n", m.Name, m.Description)
		schema(&b, "Arguments", m.InputSchema)
		schema(&b, "Result", m.OutputSchema)
		notes(&b, m.ValidationNotes)
	}
	for _, t := range help.BlockTypes {
		fmt.Fprintf(&b, "## Blocks of `%s`\n\nCall these with `session_id`, `block_id` and their arguments under `args`, by their full name or through `block.method`.\n\n", t.Creator)
		for _, m := range t.Methods {
			fmt.Fprintf(&b, "### `%s`\n\n%s\n\n", m.Invoke.Method, m.Description)
			schema(&b, "Arguments", m.ArgsSchema)
			schema(&b, "Result", m.OutputSchema)
		}
	}
	return b.String()
}

func schema(b *strings.Builder, title string, s any) {
	j, err := json.MarshalIndent(s, "", "  ")
	if err != nil || string(j) == "null" {
		return
	}
	fmt.Fprintf(b, "%s:\n\n```json\n%s\n```\n\n", title, j)
}

func notes(b *strings.Builder, ns []string) {
	for _, n := range ns {
		fmt.Fprintf(b, "- %s\n", n)
	}
	if len(ns) > 0 {
		b.WriteString("\n")
	}
}
