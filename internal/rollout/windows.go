package rollout

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata" // maintenance-window timezones must resolve in CGO-free, tzdata-less images
)

type compiledWindow struct {
	days     []time.Weekday // empty: every day
	hour     int
	minute   int
	duration time.Duration
	loc      *time.Location
}

var weekdays = map[string]time.Weekday{
	"SU": time.Sunday, "MO": time.Monday, "TU": time.Tuesday, "WE": time.Wednesday,
	"TH": time.Thursday, "FR": time.Friday, "SA": time.Saturday,
}

func (w Window) compile() (compiledWindow, error) {
	var cw compiledWindow
	freq := ""
	for part := range strings.SplitSeq(strings.TrimPrefix(strings.TrimSpace(w.RRule), "RRULE:"), ";") {
		if part = strings.TrimSpace(part); part == "" {
			continue
		}
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			return cw, fmt.Errorf("rrule: malformed part %q", part)
		}
		switch strings.ToUpper(k) {
		case "FREQ":
			freq = strings.ToUpper(v)
		case "BYDAY":
			for d := range strings.SplitSeq(v, ",") {
				wd, ok := weekdays[strings.ToUpper(strings.TrimSpace(d))]
				if !ok {
					return cw, fmt.Errorf("rrule: unsupported BYDAY value %q", d)
				}
				cw.days = append(cw.days, wd)
			}
		default:
			return cw, fmt.Errorf("rrule: unsupported part %q (supported: FREQ=DAILY|WEEKLY, BYDAY)", k)
		}
	}
	switch freq {
	case "DAILY":
		if len(cw.days) > 0 {
			return cw, errors.New("rrule: BYDAY needs FREQ=WEEKLY")
		}
	case "WEEKLY":
		if len(cw.days) == 0 {
			return cw, errors.New("rrule: FREQ=WEEKLY needs BYDAY")
		}
	default:
		return cw, fmt.Errorf("rrule: FREQ must be DAILY or WEEKLY, got %q", freq)
	}
	hh, mm, ok := strings.Cut(strings.TrimSpace(w.Start), ":")
	h, hErr := strconv.Atoi(hh)
	m, mErr := strconv.Atoi(mm)
	if !ok || hErr != nil || mErr != nil || h < 0 || h > 23 || m < 0 || m > 59 {
		return cw, fmt.Errorf("start must be HH:MM, got %q", w.Start)
	}
	cw.hour, cw.minute = h, m
	if w.Duration.D() <= 0 || w.Duration.D() > 7*24*time.Hour {
		return cw, fmt.Errorf("duration must be between 1s and 168h, got %s", w.Duration.D())
	}
	cw.duration = w.Duration.D()
	cw.loc = time.UTC
	if tz := strings.TrimSpace(w.Timezone); tz != "" {
		loc, err := time.LoadLocation(tz)
		if err != nil {
			return cw, fmt.Errorf("timezone: %w", err)
		}
		cw.loc = loc
	}
	return cw, nil
}

// openAt returns the start of the occurrence containing now, if any.
func (cw compiledWindow) openAt(now time.Time) (time.Time, bool) {
	local := now.In(cw.loc)
	// Windows may span midnight (or several days), so check occurrences that started recently.
	for back := 0; back <= 8; back++ {
		day := local.AddDate(0, 0, -back)
		if len(cw.days) > 0 && !slices.Contains(cw.days, day.Weekday()) {
			continue
		}
		start := time.Date(day.Year(), day.Month(), day.Day(), cw.hour, cw.minute, 0, 0, cw.loc)
		if !now.Before(start) && now.Before(start.Add(cw.duration)) {
			return start, true
		}
	}
	return time.Time{}, false
}

// nextOpen returns the next occurrence start after now.
func (cw compiledWindow) nextOpen(now time.Time) time.Time {
	local := now.In(cw.loc)
	for fwd := 0; fwd <= 8; fwd++ {
		day := local.AddDate(0, 0, fwd)
		if len(cw.days) > 0 && !slices.Contains(cw.days, day.Weekday()) {
			continue
		}
		start := time.Date(day.Year(), day.Month(), day.Day(), cw.hour, cw.minute, 0, 0, cw.loc)
		if start.After(now) {
			return start
		}
	}
	return time.Time{}
}

// InWindow reports whether a new wave or hop chain may start at now: always true unless the
// trigger is maintenance_window, in which case now must fall inside one of the windows. next is
// the next opening when closed.
func (p *Policy) InWindow(now time.Time) (open bool, next time.Time) {
	if p.Trigger != TriggerMaintenanceWindow {
		return true, time.Time{}
	}
	for _, w := range p.Windows {
		cw, err := w.compile()
		if err != nil {
			continue
		}
		if _, ok := cw.openAt(now); ok {
			return true, time.Time{}
		}
		if n := cw.nextOpen(now); !n.IsZero() && (next.IsZero() || n.Before(next)) {
			next = n
		}
	}
	return false, next
}
