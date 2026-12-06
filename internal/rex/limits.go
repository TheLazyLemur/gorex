//go:build darwin || freebsd || linux || windows

package rex

// serverLimits are how much the server holds at most, as Rex's server
// run flags set them: sessions and blocks on the server, windows in a
// session, and blocks in a window.
type serverLimits struct {
	sessions, blocks, windows, panes int
}

// defaultLimits are Rex's defaults; tests lower them.
var defaultLimits = serverLimits{sessions: 64, blocks: 1024, windows: 64, panes: 64}

// As in Rex, the server and session limits are checked before any block
// starts, and again as the blocks join the server, which others may have
// filled meanwhile; those of a window once the blocks joined, which then
// close. Each check is under the server's lock.

// roomForSession fails when the server holds its most sessions.
func (s *Server) roomForSession() error {
	if len(s.rsessions) >= s.limits.sessions {
		return apiErr(CodeConflict, "server already has its maximum of %d sessions; destroy one before creating another", s.limits.sessions)
	}
	return nil
}

// roomForBlocks fails when n more blocks would go past the server's most.
func (s *Server) roomForBlocks(n int) error {
	if len(s.blocks)+n > s.limits.blocks {
		return apiErr(CodeConflict, "limit reached: the server already has its maximum of %d blocks; close one before creating another", s.limits.blocks)
	}
	return nil
}

// roomForWindows fails when windows more windows would go past a
// session's most, or a window, named by its ID or new when "", would
// hold more blocks than its most, panes.
func (s *Server) roomForWindows(rs *rsession, windows int, window string, panes int) error {
	if len(rs.model.Windows)+windows > s.limits.windows {
		return apiErr(CodeConflict, "limit reached: the session already has its maximum of %d windows; close one before opening another", s.limits.windows)
	}
	if panes > s.limits.panes {
		name := "window " + window
		if window == "" {
			name = "the new window"
		}
		return apiErr(CodeConflict, "limit reached: %s would have %d panes, more than its maximum of %d; close a pane or use another window", name, panes, s.limits.panes)
	}
	return nil
}

// refuse closes blocks that joined a session for a change a limit
// refused.
func (s *Server) refuse(rs *rsession, layout *LayoutNode, started []*block) {
	for _, b := range started {
		n, _ := find(layout, b.id)
		l := s.life(n.Block, "request")
		s.dropBlock(b.id)
		s.emit(rs, "block_closed", l)
	}
	kill(started)
}
