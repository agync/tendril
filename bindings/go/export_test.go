package tendril

// HoldCall counts a call on the handle, as a running Read or Write does, until release.
func (s *Stream) HoldCall() (release func()) {
	if _, ok := s.acquire(); !ok {
		return func() {}
	}
	return s.release
}
