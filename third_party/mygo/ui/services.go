package ui

import "weak"

// Services provides persistent window services for custom controls and
// asynchronous work. It owns no frame data and does not retain the window.
// Clipboard and URL methods run on the UI thread; Invalidate may run on
// any goroutine. Models are still updated through Window.Update.
type Services struct{ owner weak.Pointer[engine] }

// Services returns the persistent services of this frame's window.
func (c *Context) Services() Services {
	if c == nil {
		return Services{}
	}
	return c.services
}

func (s Services) Invalidate() {
	if rt := s.owner.Value(); rt != nil {
		rt.host.invalidate()
	}
}
func (s Services) ReadClipboard() string {
	if rt := s.owner.Value(); rt != nil && !rt.closed {
		return rt.host.readClipboard()
	}
	return ""
}
func (s Services) WriteClipboard(text string) {
	if rt := s.owner.Value(); rt != nil && !rt.closed {
		rt.host.writeClipboard(text)
	}
}

// HidePointerUntilMoved hides the pointer until it moves, as a terminal
// does while the user types (macOS only).
func (s Services) HidePointerUntilMoved() {
	if rt := s.owner.Value(); rt != nil && !rt.closed {
		rt.host.hidePointer()
	}
}

// InputSource returns the ID of the keyboard input source in use, "" where
// the platform has none to choose (macOS only).
func (s Services) InputSource() string {
	if rt := s.owner.Value(); rt != nil && !rt.closed {
		return rt.host.inputSource()
	}
	return ""
}

// SetInputSource selects the keyboard input source of an ID InputSource
// gave.
func (s Services) SetInputSource(id string) {
	if rt := s.owner.Value(); rt != nil && !rt.closed {
		rt.host.setInputSource(id)
	}
}

func (s Services) OpenURL(url string) {
	if rt := s.owner.Value(); rt != nil && !rt.closed {
		rt.host.openURL(url, nil)
	}
}
