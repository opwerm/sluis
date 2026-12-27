package audit

import (
	"context"
	"encoding/json"
	"errors"
)

// PseudonymOf is the pseudonym under which a record written now would name s, for a record that names a second person in
// its product object: a record has one subject, and its pseudonym is the only one that audit's emitter makes. So it lays
// out a record of the action a about s, sends nothing, and reads the pseudonym back. a must be an Authentication action
// (class 3002), whose subject is user.uid, and none of its row's members may be required.
func PseudonymOf(ctx context.Context, e *Emitter, a Action, s Subject) (string, error) {
	rec, _, err := e.Record(ctx, Event{Action: a, Status: StatusSuccess, Tenant: s.Tenant, Subject: &s})
	if err != nil {
		return "", err
	}
	var out struct {
		User struct {
			UID string `json:"uid"`
		} `json:"user"`
	}
	if err := json.Unmarshal(rec, &out); err != nil || out.User.UID == "" {
		return "", errors.New("audit: the record names no user")
	}
	return out.User.UID, nil
}
