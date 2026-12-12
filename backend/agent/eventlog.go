package main

// The Windows Event Log collector, in the spirit of Wazuh's logcollector
// "eventchannel" input. This file is the platform-neutral part: which
// channels and events to read, the query, turning an event's XML into the
// record SEER's Windows adapter reads, and the loop that resumes where SEER
// last confirmed. eventlog_windows.go supplies the Windows API calls, so
// everything here is unit tested on any machine.

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"log"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// KindWindows is the source type SEER's Windows adapter reads.
const KindWindows = "windows"

// EventChannel is one Windows log and the events SEER wants from it.
// An empty IDs list means every event in the channel.
type EventChannel struct {
	Name string
	IDs  []int
}

// defaultEventChannels are the events SEER's detections use. Reading only
// these (as Wazuh's default eventchannel queries do) keeps a busy server
// from flooding SEER with routine noise such as every service logon.
var defaultEventChannels = []EventChannel{
	{Name: "Security", IDs: []int{
		1102,             // audit log cleared
		4624, 4625, 4648, // logon success, failure, explicit credentials
		4688,       // process created (command line when auditing is on)
		4697, 4698, // service installed, scheduled task created
		4720, 4722, 4724, 4726, // account created, enabled, password reset, deleted
		4728, 4732, 4756, // added to a privileged group
		4740, // account locked out
		4771, // Kerberos pre-authentication failed
	}},
	{Name: "System", IDs: []int{
		104,  // an event log was cleared
		7045, // a service was installed
	}},
	{Name: "Microsoft-Windows-PowerShell/Operational", IDs: []int{
		4104, // script block (the code PowerShell actually ran)
	}},
	{Name: "Microsoft-Windows-Sysmon/Operational", IDs: []int{
		1, 3, 8, 10, 11, 12, 13, 22, 23, // read only if Sysmon is installed
	}},
	{Name: "Microsoft-Windows-Windows Defender/Operational", IDs: []int{
		1116, 1117, 1119, // malware detected, action taken, action failed
		5001,       // real-time protection switched off
		5007,       // Defender settings changed
		5010, 5012, // scanning switched off
	}},
}

// The Event Log's query language accepts only so many conditions; past
// this the IDs are checked here instead of in the query.
const maxQueryIDs = 20

// buildEventQuery asks for events newer than the cursor, oldest first.
func buildEventQuery(ids []int, after uint64) string {
	condition := fmt.Sprintf("EventRecordID>%d", after)

	if len(ids) > 0 && len(ids) <= maxQueryIDs {
		parts := make([]string, len(ids))
		for i, id := range ids {
			parts[i] = "EventID=" + strconv.Itoa(id)
		}
		condition = "(" + strings.Join(parts, " or ") + ") and " + condition
	}

	return "*[System[" + condition + "]]"
}

// ---- turning an event into a record ------------------------------------

// The size limits keep every record well under the 64 KiB SEER accepts.
// PowerShell script blocks are the large ones; the first 16 KiB is where
// the payload of a malicious script is, and the rest is truncated.
const (
	maxFieldBytes   = 16 * 1024
	maxMessageBytes = 2 * 1024
	maxRecordBytes  = 56 * 1024
)

type xmlEvent struct {
	System struct {
		Provider struct {
			Name string `xml:"Name,attr"`
		} `xml:"Provider"`
		EventID     string `xml:"EventID"`
		Level       string `xml:"Level"`
		TimeCreated struct {
			SystemTime string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
		EventRecordID uint64 `xml:"EventRecordID"`
		Channel       string `xml:"Channel"`
		Computer      string `xml:"Computer"`
		Security      struct {
			UserID string `xml:"UserID,attr"`
		} `xml:"Security"`
	} `xml:"System"`
	EventData struct {
		Data []struct {
			Name  string `xml:"Name,attr"`
			Value string `xml:",chardata"`
		} `xml:"Data"`
	} `xml:"EventData"`
	UserData struct {
		Inner []xmlNode `xml:",any"`
	} `xml:"UserData"`
}

type xmlNode struct {
	XMLName  xml.Name
	Value    string    `xml:",chardata"`
	Children []xmlNode `xml:",any"`
}

// rawEvent is one event as the Windows API hands it over: the event's XML
// and, when the provider could render it, its human-readable message.
type rawEvent struct {
	XML     string
	Message string
}

func clip(value string, limit int) string {
	if len(value) <= limit {
		return value
	}
	cut := value[:limit]
	for !utf8.ValidString(cut) && len(cut) > 0 {
		cut = cut[:len(cut)-1]
	}
	return cut + " ...[truncated]"
}

// eventFields turns the XML into the flat "export" shape SEER's Windows
// adapter accepts: {"EventID", "Channel", "Computer", "EventData": {...}}.
func eventFields(raw rawEvent) (map[string]any, uint64, error) {
	var event xmlEvent
	if err := xml.Unmarshal([]byte(raw.XML), &event); err != nil {
		return nil, 0, fmt.Errorf("unreadable event XML: %w", err)
	}

	id, err := strconv.Atoi(strings.TrimSpace(event.System.EventID))
	if err != nil {
		return nil, 0, fmt.Errorf("event has no event ID")
	}

	data := map[string]any{}
	var inserts []string

	for _, item := range event.EventData.Data {
		value := clip(strings.TrimSpace(item.Value), maxFieldBytes)
		if item.Name == "" {
			// Classic events carry unnamed values in order; the adapter
			// knows the positions of the ones it uses.
			inserts = append(inserts, value)
			continue
		}
		data[item.Name] = value
	}

	// Some events (log cleared, many Defender ones) use UserData: one
	// wrapper element whose children are the fields.
	for _, wrapper := range event.UserData.Inner {
		for _, child := range wrapper.Children {
			if _, taken := data[child.XMLName.Local]; !taken {
				data[child.XMLName.Local] = clip(strings.TrimSpace(child.Value), maxFieldBytes)
			}
		}
	}

	fields := map[string]any{
		"EventID":       id,
		"Channel":       event.System.Channel,
		"ProviderName":  event.System.Provider.Name,
		"Computer":      event.System.Computer,
		"TimeCreated":   event.System.TimeCreated.SystemTime,
		"EventRecordID": strconv.FormatUint(event.System.EventRecordID, 10),
		"Level":         strings.TrimSpace(event.System.Level),
		"UserID":        event.System.Security.UserID,
		"EventData":     data,
	}

	if len(inserts) > 0 && len(data) == 0 {
		fields["StringInserts"] = inserts
	}
	if raw.Message != "" {
		fields["Message"] = clip(strings.TrimSpace(raw.Message), maxMessageBytes)
	}

	return fields, event.System.EventRecordID, nil
}

// encodeFields makes the JSON line, giving up the message and then the
// largest values first if the event is still too big.
func encodeFields(fields map[string]any) ([]byte, error) {
	line, err := json.Marshal(fields)
	if err != nil || len(line) <= maxRecordBytes {
		return line, err
	}

	delete(fields, "Message")
	if line, err = json.Marshal(fields); err != nil || len(line) <= maxRecordBytes {
		return line, err
	}

	data, _ := fields["EventData"].(map[string]any)
	names := make([]string, 0, len(data))
	for name := range data {
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool {
		return len(fmt.Sprint(data[names[i]])) > len(fmt.Sprint(data[names[j]]))
	})

	for _, name := range names {
		data[name] = clip(fmt.Sprint(data[name]), 1024)
		if line, err = json.Marshal(fields); err != nil || len(line) <= maxRecordBytes {
			return line, err
		}
	}

	return nil, errors.New("event too large to send")
}

// eventRecord makes the Record the shipper sends. The channel stands in for
// the file and the event's record number for the offset, so the shipper's
// usual "confirm only after SEER accepted it" applies unchanged.
func eventRecord(channel string, raw rawEvent) (Record, uint64, int, error) {
	fields, recordID, err := eventFields(raw)
	if err != nil {
		return Record{}, 0, 0, err
	}

	line, err := encodeFields(fields)
	if err != nil {
		return Record{}, recordID, fields["EventID"].(int), err
	}

	sum := sha1.Sum([]byte(channel + "|" + strconv.FormatUint(recordID, 10)))

	return Record{
		Kind:  KindWindows,
		Line:  string(line),
		ID:    "w:" + hex.EncodeToString(sum[:10]),
		File:  eventLogKey(channel),
		Inode: 0,
		End:   int64(recordID),
	}, recordID, fields["EventID"].(int), nil
}

func eventLogKey(channel string) string { return "eventlog:" + channel }

// ---- the collector loop ---------------------------------------------

var (
	errChannelMissing = errors.New("channel not found")
	errAccessDenied   = errors.New("access denied")
)

// eventSource is what the collector needs from Windows.
type eventSource interface {
	// Newest returns the highest record number in a channel (0 when empty).
	Newest(channel string) (uint64, error)
	// Read returns up to max events matching the query, oldest first.
	Read(channel, query string, max int) ([]rawEvent, error)
}

type EventLogCollector struct {
	Source        eventSource
	Channels      []EventChannel
	Out           chan<- Record
	State         *State
	Status        *Status
	Interval      time.Duration
	FromBeginning bool

	cursors map[string]uint64
	// Channels that do not exist (Sysmon not installed) are looked for
	// again now and then, so installing Sysmon later just works.
	retryAt map[string]time.Time
	now     func() time.Time
}

const (
	eventsPerRead     = 200
	missingRetryAfter = 5 * time.Minute
)

func (c *EventLogCollector) Run(ctx context.Context) {
	if c.cursors == nil {
		c.cursors = map[string]uint64{}
	}
	if c.retryAt == nil {
		c.retryAt = map[string]time.Time{}
	}
	if c.now == nil {
		c.now = time.Now
	}

	for ctx.Err() == nil {
		for _, channel := range c.Channels {
			// Keep reading a busy channel until it is caught up.
			for c.poll(ctx, channel) == eventsPerRead && ctx.Err() == nil {
			}
		}
		sleep(ctx, c.Interval)
	}
}

// poll reads one round of new events from one channel and returns how
// many it read.
func (c *EventLogCollector) poll(ctx context.Context, channel EventChannel) int {
	key := eventLogKey(channel.Name)

	if until, waiting := c.retryAt[channel.Name]; waiting && c.now().Before(until) {
		return 0
	}

	cursor, started := c.cursors[channel.Name]
	if !started {
		var ok bool
		if cursor, ok = c.startCursor(channel.Name); !ok {
			return 0
		}
		c.cursors[channel.Name] = cursor
		c.Status.Watch(KindWindows, key)
	}

	events, err := c.Source.Read(channel.Name, buildEventQuery(channel.IDs, cursor), eventsPerRead)
	if !c.channelUsable(channel.Name, key, err) {
		return 0
	}

	if len(events) == 0 {
		c.checkCleared(channel.Name, key, cursor)
		return 0
	}

	wanted := map[int]bool{}
	for _, id := range channel.IDs {
		wanted[id] = true
	}

	for _, raw := range events {
		record, recordID, eventID, err := eventRecord(channel.Name, raw)
		if recordID > c.cursors[channel.Name] {
			// Move past this event even when it cannot be sent, or one
			// bad event would be read again forever.
			c.cursors[channel.Name] = recordID
		}
		if err != nil {
			log.Printf("skipping an event in %s: %v", channel.Name, err)
			continue
		}
		if len(wanted) > 0 && !wanted[eventID] {
			continue
		}

		select {
		case c.Out <- record:
		case <-ctx.Done():
			return 0
		}
	}

	return len(events)
}

// startCursor decides where to begin: where SEER last confirmed, or for a
// channel never read before, at its newest event, so installing the agent
// does not send years of history (unless from_beginning is set).
func (c *EventLogCollector) startCursor(name string) (uint64, bool) {
	key := eventLogKey(name)

	if position, found := c.State.Get(key); found {
		return uint64(position.Offset), true
	}

	newest, err := c.Source.Newest(name)
	if !c.channelUsable(name, key, err) {
		return 0, false
	}

	start := newest
	if c.FromBeginning {
		start = 0
	}

	c.State.Reset(key, 0, int64(start))
	return start, true
}

// channelUsable records why a channel cannot be read, if it cannot.
func (c *EventLogCollector) channelUsable(name, key string, err error) bool {
	switch {
	case err == nil:
		delete(c.retryAt, name)
		c.Status.ClearUnreadable(key)
		return true
	case errors.Is(err, errChannelMissing):
		c.retryAt[name] = c.now().Add(missingRetryAfter)
		return false
	case errors.Is(err, errAccessDenied):
		c.Status.SetUnreadable(key, err)
		c.retryAt[name] = c.now().Add(missingRetryAfter)
		return false
	default:
		log.Printf("cannot read %s: %v", name, err)
		return false
	}
}

// checkCleared notices a log that was cleared or recreated: its newest
// record number is now below our position, so start again from its
// beginning. (Clearing the Security log is itself reported, as 1102.)
func (c *EventLogCollector) checkCleared(name, key string, cursor uint64) {
	newest, err := c.Source.Newest(name)
	if err != nil || newest >= cursor {
		return
	}

	log.Printf("%s was cleared or recreated; reading it from the start", name)
	c.cursors[name] = 0
	c.State.Reset(key, 0, 0)
}

// channelsFromConfig lets an administrator replace the default channels.
// Each entry is a channel name; every event in it is sent.
func channelsFromConfig(names []string) []EventChannel {
	if len(names) == 0 {
		return defaultEventChannels
	}
	channels := make([]EventChannel, 0, len(names))
	for _, name := range names {
		if name = strings.TrimSpace(name); name != "" {
			channels = append(channels, EventChannel{Name: name})
		}
	}
	return channels
}
