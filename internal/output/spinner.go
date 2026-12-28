package output

import (
	"fmt"
	"io"
	"sync"
	"time"
)

var spinnerFrames = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

// Spinner displays a single-line animated status indicator on an interactive TTY.
type Spinner struct {
	w       io.Writer
	palette palette
	start   time.Time

	mu      sync.Mutex
	stage   string
	running bool
	stopCh  chan struct{}
	doneCh  chan struct{}
}

// NewSpinner creates a new Spinner writing to w.
func NewSpinner(w io.Writer, noColor bool) *Spinner {
	return &Spinner{
		w:       w,
		palette: palette{enabled: useColor(w, noColor)},
		start:   time.Now(),
	}
}

// Start begins animating the spinner with the given initial stage label.
func (s *Spinner) Start(stage string) {
	s.mu.Lock()
	if s.running {
		s.stage = stage
		s.mu.Unlock()
		return
	}
	s.stage = stage
	s.running = true
	s.start = time.Now()
	s.stopCh = make(chan struct{})
	s.doneCh = make(chan struct{})
	s.mu.Unlock()

	go s.loop()
}

// SetStage updates the text displayed next to the spinner.
func (s *Spinner) SetStage(stage string) {
	s.mu.Lock()
	s.stage = stage
	s.mu.Unlock()
}

// Stop halts the spinner and clears its terminal line.
func (s *Spinner) Stop() {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return
	}
	s.running = false
	close(s.stopCh)
	done := s.doneCh
	s.mu.Unlock()

	<-done
	fmt.Fprint(s.w, "\r\033[2K")
}

func (s *Spinner) loop() {
	defer close(s.doneCh)
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()

	frameIdx := 0
	s.draw(frameIdx)

	for {
		select {
		case <-s.stopCh:
			return
		case <-ticker.C:
			frameIdx = (frameIdx + 1) % len(spinnerFrames)
			s.draw(frameIdx)
		}
	}
}

func (s *Spinner) draw(frameIdx int) {
	s.mu.Lock()
	stage := s.stage
	elapsed := time.Since(s.start)
	s.mu.Unlock()

	frame := s.palette.cyan(spinnerFrames[frameIdx])
	secs := fmt.Sprintf("%.1fs", elapsed.Seconds())
	fmt.Fprintf(s.w, "\r\033[2K  %s %s %s", frame, stage, s.palette.dim("("+secs+")"))
}
