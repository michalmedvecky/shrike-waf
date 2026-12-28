package link

import (
	"bytes"
	"encoding/json"
	"errors"
	"time"

	"github.com/michalmedvecky/shrike-waf/controlplane/internal/ulid"
)

// envelope is the C10 Envelope. Unknown fields are ignored.
type envelope struct {
	Type    string          `json:"type"`
	ID      string          `json:"id"`
	ReplyTo *string         `json:"reply_to,omitempty"`
	Body    json.RawMessage `json:"body"`
}

// parseEnvelope checks the envelope of a received message. A message that
// fails is a protocol error (4003): without a valid id it cannot even be
// answered with an error.
func parseEnvelope(data []byte) (envelope, error) {
	var raw struct {
		Type    *string         `json:"type"`
		ID      *string         `json:"id"`
		ReplyTo json.RawMessage `json:"reply_to"`
		Body    json.RawMessage `json:"body"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return envelope{}, errors.New("not a JSON object with string type and id")
	}
	switch {
	case raw.Type == nil:
		return envelope{}, errors.New("no type")
	case raw.ID == nil || !ulid.Valid(*raw.ID):
		return envelope{}, errors.New("id is not a ULID")
	case !isObject(raw.Body):
		return envelope{}, errors.New("body is not an object")
	}
	env := envelope{Type: *raw.Type, ID: *raw.ID, Body: raw.Body}
	if len(raw.ReplyTo) > 0 && !bytes.Equal(raw.ReplyTo, []byte("null")) {
		var r string
		if json.Unmarshal(raw.ReplyTo, &r) != nil || !ulid.Valid(r) {
			return envelope{}, errors.New("reply_to is neither null nor a ULID")
		}
		env.ReplyTo = &r
	}
	return env, nil
}

func isObject(raw json.RawMessage) bool {
	t := bytes.TrimLeft(raw, " \t\r\n")
	return len(t) > 0 && t[0] == '{'
}

// helloBody is the part of HelloBody the control plane reads; every key
// the schema requires must be present.
type helloBody struct {
	InstanceID   *string            `json:"instance_id"`
	Name         *string            `json:"name"`
	Labels       *map[string]string `json:"labels"`
	Version      *string            `json:"version"`
	Commit       *string            `json:"commit"`
	Capabilities *[]string          `json:"capabilities"`
	Revision     json.RawMessage    `json:"revision"`
	Delivery     json.RawMessage    `json:"delivery"`
}

func parseHello(body json.RawMessage) (helloBody, error) {
	var h helloBody
	if err := json.Unmarshal(body, &h); err != nil {
		return h, errors.New("hello body does not match HelloBody")
	}
	// revision and delivery are read by helloDelivery, which never
	// refuses the link over them.
	if h.InstanceID == nil || h.Name == nil || h.Labels == nil || h.Version == nil || h.Commit == nil ||
		h.Capabilities == nil {
		return h, errors.New("hello body lacks a required key")
	}
	return h, nil
}

// statusBody is StatusBody: the daemon's time and its C3 Status, which is
// stored as sent (the daemon owns that shape).
type statusBody struct {
	Time   *string         `json:"time"`
	Status json.RawMessage `json:"status"`
}

func parseStatus(body json.RawMessage) (time.Time, json.RawMessage, error) {
	var s statusBody
	if err := json.Unmarshal(body, &s); err != nil || s.Time == nil || !isObject(s.Status) {
		return time.Time{}, nil, errors.New("status body must have time (a timestamp) and status (an object)")
	}
	t, err := time.Parse(time.RFC3339Nano, *s.Time)
	if err != nil {
		return time.Time{}, nil, errors.New("status time is not an RFC 3339 timestamp")
	}
	return t, s.Status, nil
}

// stamp formats a C3 Timestamp: RFC 3339, UTC, milliseconds.
func stamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

// capabilities are what this control plane serves, announced in
// hello_ack: config (delivery). Not yet events, labels or api, so a
// daemon uses none of those (C10 "A sender uses only types the peer
// announced"). A function, so that no caller can change the list.
func capabilities() []string { return []string{"config"} }

// helloAck is HelloAckBody. The event cursor is null until there is an
// event store.
type helloAck struct {
	InstanceID   string   `json:"instance_id"`
	Capabilities []string `json:"capabilities"`
	EventsCursor *string  `json:"events_cursor"`
	Time         string   `json:"time"`
}

// errorBody is ErrorBody.
type errorBody struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Error codes of ErrorBody that the control plane sends.
const (
	errUnsupported = "unsupported"
	errBadRequest  = "bad_request"
	errBusy        = "busy"
)
