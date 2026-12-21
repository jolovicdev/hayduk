package engine

import "github.com/jolovicdev/hayduk/internal/protocol"

// profiles lists saved msfrpcd endpoints without passwords.
func (e *Engine) profiles() []protocol.ProfilePayload {
	if e.cfg.Store == nil {
		return []protocol.ProfilePayload{}
	}
	if p := e.cfg.Store.ListProfiles(); p != nil {
		return p
	}
	return []protocol.ProfilePayload{}
}
