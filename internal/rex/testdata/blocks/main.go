// Command blocks is a block plugin for tests: it keeps a state for each
// block, saves and restores it, and says what its orders tell it to.
//
// Its argument is a file it logs each line it reads to, after a line with
// its process ID. The orders are in that file's name with .orders added, a
// JSON object of message types, read anew for each message: the value for
// one is what to do in place of answering it, a word below, the lines to
// write, or both, $ID in them standing for the request's and $BLOCK for the block.
//
// The terminal of a block it draws starts with the terminal's size, and the
// log has each frame the server sends it. The orders for terminal.open have
// words of their own, below.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

type message struct {
	Type    string          `json:"type"`
	ID      uint64          `json:"id"`
	Seq     uint64          `json:"seq"`
	BlockID string          `json:"block_id"`
	Flavor  string          `json:"flavor"`
	Method  string          `json:"method"`
	Options json.RawMessage `json:"options"`
	Args    json.RawMessage `json:"args"`
	Dir     string          `json:"dir"`
	Newest  int             `json:"api_revision"`
	open
}

const welcome = `{"type":"welcome","api_revision":%d,"version":"v1","creators":[{"name":"com.example.probe","title":"Probe","description":"Keeps a state.","flavors":[` +
	`{"name":"page","title":"Page","description":"Shows nothing."},` +
	`{"name":"strict","title":"Strict","description":"Has options.","options_schema":{"type":"object","properties":{"state":{"type":"string"}},"required":["state"],"additionalProperties":false}},` +
	`{"name":"screen","title":"Screen","description":"Draws.","ui":["terminal"]}],"api":{` +
	`"events":{"changed":{"type":"object","properties":{"state":{"type":"string"}},"required":["state"]}},` +
	`"methods":{"get":{"description":"Get the state.","output_schema":{"type":"object","properties":{"state":{"type":"string"}},"required":["state"]}},` +
	`"set":{"description":"Set the state.","input_schema":{"type":"object","properties":{"state":{"type":"string"}},"required":["state"]},"actions":[{"name":"set","title":"Set State","description":"Set the state."}]},` +
	`"print":{"description":"Draw in the terminal."},"say":{"description":"Write lines."},"order":{"description":"Follow the orders for the method."}}}}]}`

func main() {
	out := os.NewFile(4, "out")
	log, err := os.OpenFile(os.Args[1], os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		panic(err)
	}
	fmt.Fprintf(log, "pid %d\n", os.Getpid())
	say := func(format string, args ...any) { fmt.Fprintf(out, format+"\n", args...) }
	states, seqs := map[string]string{}, map[string]uint64{}
	endpoint, terms := "", map[string]*terminal{}
	in := bufio.NewReader(os.NewFile(3, "in"))
	for {
		line, err := in.ReadString('\n')
		if err != nil {
			fmt.Fprintln(log, "end")
			return
		}
		log.WriteString(line)
		var m message
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			panic(err)
		}
		name := m.Type
		if m.Type == "block.call" {
			name += " " + m.Method
		}
		order := orders()[name]
		if m.Type == "hello" {
			endpoint = m.Endpoint
		}
		if m.Type == "terminal.open" {
			opened[m.BlockID] = m.StreamID
			var word string
			if json.Unmarshal(order, &word); order == nil || slices.Contains(terminalWords, word) {
				terms[m.BlockID] = openTerminal(endpoint, word, m, log, say)
				continue
			}
		}
		if follow(say, order, m) {
			continue
		}
		reply := func(result string) { say(`{"type":"reply","id":%d%s}`, m.ID, result) }
		fail := func(err error) {
			b, _ := json.Marshal(err.Error())
			reply(`,"error":{"code":"internal","message":` + string(b) + `}`)
		}
		switch m.Type {
		case "hello":
			say(welcome, min(m.Newest, 44))
		case "ping":
			reply("")
		case "block.create", "block.restore":
			if m.Dir != "" {
				b, err := os.ReadFile(filepath.Join(m.Dir, "state"))
				if err != nil {
					fail(err)
					continue
				}
				states[m.BlockID] = string(b)
				reply("")
				continue
			}
			var o struct{ State string } // new, or gone before it was saved
			json.Unmarshal(m.Options, &o)
			states[m.BlockID] = o.State
			reply("")
		case "block.snapshot":
			if err := os.WriteFile(filepath.Join(m.Dir, "state"), []byte(states[m.BlockID]), 0o600); err != nil {
				fail(err)
				continue
			}
			reply("")
		case "block.close":
			delete(states, m.BlockID)
			reply("")
		case "block.event":
			say(`{"type":"ack","block_id":%q,"seq":%d}`, m.BlockID, m.Seq)
		case "block.call":
			state, _ := json.Marshal(states[m.BlockID])
			switch m.Method {
			case "get":
				reply(`,"result":{"state":` + string(state) + `}`)
			case "set":
				var a struct{ State string }
				json.Unmarshal(m.Args, &a)
				states[m.BlockID] = a.State
				state, _ = json.Marshal(a.State)
				seqs[m.BlockID]++
				say(`{"type":"block.action","block_id":%q,"seq":%d,"action":{"type":"event","payload":{"name":"changed","payload":{"state":%s}}}}`, m.BlockID, seqs[m.BlockID], state)
				reply("")
			case "print":
				if err := terms[m.BlockID].print(m.Args); err != nil {
					fail(err)
					continue
				}
				reply("")
			case "say":
				follow(say, m.Args, m)
			}
		case "shutdown":
			say(`{"type":"bye","reason":"shutdown"}`)
			return
		}
	}
}

// orders are the orders as they are now, none when there is no file.
func orders() map[string]json.RawMessage {
	b, _ := os.ReadFile(os.Args[1] + ".orders")
	var o map[string]json.RawMessage
	json.Unmarshal(b, &o)
	return o
}

// opened is the last terminal stream asked for of each block.
var opened = map[string]uint64{}

// follow does what an order says, and reports whether there was one.
func follow(say func(string, ...any), order json.RawMessage, m message) bool {
	if len(order) == 0 {
		return false
	}
	var word string
	var o struct {
		Lines []string `json:"lines"`
		Then  string   `json:"then"`
	}
	if json.Unmarshal(order, &word) != nil {
		if err := json.Unmarshal(order, &o); err != nil {
			panic(err)
		}
		word = o.Then
	}
	if word == "sh" { // before it says anything
		cmd := exec.Command("/bin/sh", os.Args[1]+".sh", m.Dir)
		if b, err := cmd.CombinedOutput(); err != nil {
			panic(string(b))
		}
	}
	for _, l := range o.Lines {
		say("%s", strings.NewReplacer("$ID", fmt.Sprint(m.ID), "$BLOCK", m.BlockID, "$STREAM", fmt.Sprint(opened[m.BlockID])).Replace(l))
	}
	switch word {
	case "exit":
		os.Exit(3)
	case "hang":
		time.Sleep(time.Hour)
	case "huge":
		f, err := os.Create(filepath.Join(m.Dir, "huge"))
		if err != nil {
			panic(err)
		}
		f.Truncate(1 << 30)
		f.Close()
		return false
	case "sh":
		return len(o.Lines) > 0
	}
	return true
}
