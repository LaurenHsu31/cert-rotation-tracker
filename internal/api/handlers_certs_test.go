package api

import (
	"strings"
	"testing"

	"certtracker/internal/reminder"
)

type fakeCfg struct{}

func (fakeCfg) DefaultReminderDays() []int { return nil }

func baseInput() *certInput {
	return &certInput{
		Name: "payments-api token", Kind: "token", Environment: "prd",
		IssuedDate: "2026-01-01", ExpiryDate: "2027-01-01",
		ReminderDays: []int{10},
	}
}

func TestRepeatScheduleNullFollowsTracker(t *testing.T) {
	c, err := baseInput().toCertificate(fakeCfg{})
	if err != nil {
		t.Fatal(err)
	}
	if c.ReminderEscalation != nil {
		t.Errorf("omitted schedule should stay nil (tracker default), got %v", *c.ReminderEscalation)
	}
}

func TestRepeatScheduleCustomIsSorted(t *testing.T) {
	in := baseInput()
	in.ReminderEscalation = &reminder.Rules{{WithinDays: 3, EveryDays: 1}, {WithinDays: 14, EveryDays: 3}}
	c, err := in.toCertificate(fakeCfg{})
	if err != nil {
		t.Fatal(err)
	}
	if c.ReminderEscalation == nil || c.ReminderEscalation.String() != "3:1,14:3" {
		t.Errorf("got %v, want 3:1,14:3", c.ReminderEscalation)
	}
}

func TestRepeatScheduleOffNeedsAMilestone(t *testing.T) {
	in := baseInput()
	in.ReminderEscalation = &reminder.Rules{}
	c, err := in.toCertificate(fakeCfg{})
	if err != nil || c.ReminderEscalation == nil || len(*c.ReminderEscalation) != 0 {
		t.Fatalf("repeats off with a milestone should be kept as an empty ladder, got %v (%v)", c, err)
	}

	in.ReminderDays = []int{}
	if _, err := in.toCertificate(fakeCfg{}); err == nil || !strings.Contains(err.Error(), "milestone") {
		t.Errorf("no milestones and no repeats should be refused, got %v", err)
	}
}

func TestRepeatScheduleRejectsBadSteps(t *testing.T) {
	in := baseInput()
	in.ReminderEscalation = &reminder.Rules{{WithinDays: 14, EveryDays: 0}}
	if _, err := in.toCertificate(fakeCfg{}); err == nil || !strings.HasPrefix(err.Error(), "Repeat schedule:") {
		t.Errorf("a zero interval should be refused, got %v", err)
	}
}
