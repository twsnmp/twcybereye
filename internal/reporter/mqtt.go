package reporter

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	mqtt "github.com/eclipse/paho.mqtt.golang"
	"github.com/twsnmp/twcybereye/internal/event"
)

// MQTTSink publishes normalized JSON events to an MQTT broker.
type MQTTSink struct {
	topic  string
	client mqtt.Client
	mu     sync.Mutex
}

// NewMQTTSink configures an MQTT client sink for the given broker URL and topic.
func NewMQTTSink(brokerURL, topic string) (*MQTTSink, error) {
	brokerURL = strings.TrimSpace(brokerURL)
	if brokerURL == "" {
		return nil, fmt.Errorf("empty mqtt broker url")
	}
	if strings.TrimSpace(topic) == "" {
		topic = "twcybereye/alerts"
	}

	host, _ := os.Hostname()
	if host == "" {
		host = "sensor"
	}
	opts := mqtt.NewClientOptions().
		AddBroker(brokerURL).
		SetClientID(fmt.Sprintf("twcybereye-%s-%d", host, time.Now().UnixNano()%100000)).
		SetAutoReconnect(true).
		SetConnectRetry(true).
		SetConnectTimeout(3 * time.Second).
		SetWriteTimeout(2 * time.Second)

	client := mqtt.NewClient(opts)
	// Connect asynchronously/non-fatally if broker is temporarily unreachable; Send checks connection.
	tok := client.Connect()
	_ = tok.WaitTimeout(3 * time.Second)

	return &MQTTSink{
		topic:  topic,
		client: client,
	}, nil
}

func (m *MQTTSink) Send(ctx context.Context, ev event.Event) error {
	payload, err := ev.ToJSON()
	if err != nil {
		return err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if !m.client.IsConnected() {
		tok := m.client.Connect()
		if !tok.WaitTimeout(2 * time.Second) {
			return fmt.Errorf("mqtt connect timeout")
		}
		if err := tok.Error(); err != nil {
			return fmt.Errorf("mqtt connect: %w", err)
		}
	}

	pubTok := m.client.Publish(m.topic, 0, false, payload)
	select {
	case <-pubTok.Done():
		return pubTok.Error()
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(2 * time.Second):
		return fmt.Errorf("mqtt publish timeout")
	}
}

func (m *MQTTSink) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.client != nil && m.client.IsConnected() {
		m.client.Disconnect(250)
	}
	return nil
}
