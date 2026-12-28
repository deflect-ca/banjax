// Copyright (c) 2020, eQualit.ie inc.
// All rights reserved.
//
// This source code is licensed under the BSD-style license found in the
// LICENSE file in the root directory of this source tree.

package internal

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"log"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/segmentio/kafka-go"
)

/*
sample baskerville message:

	{
		"Value": "0.0.0.0",
		"Name": "challenge_ip",
		"duration": 15.0,
		"session_id": "ID",
		"source": "behave",
		"start": "2023-09-27 08:04:43",
		"host": "example.com",
		"end": "2023-09-27 08:04:58",
		"urls": "[[\"2023-09-27 08:04:43\", \"/some/url\"], [\"2023-09-27 08:04:58\", \"/another/url\"]]"
	}
*/
type commandMessage struct {
	Name      string
	Value     string
	Host      string `json:"host"`
	SessionId string `json:"session_id"`
	Source    string `json:"source"`
	PrintLog  bool   `json:"print_log"`
	TTL       int    `json:"ttl"`
	UA        string `json:"ua"`
	// optional difficulty for altcha_challenge_* commands, clamped to
	// [AltChaMaxNumberMin, AltChaMaxNumberMax]; absent means config.AltChaMaxNumber
	AltChaMaxNumber *int64 `json:"altcha_max_number"`
	// optional for altcha_challenge_* commands: true stores an AltChaClickChallenge (the
	// one-click checkbox challenge) instead of an AltChaChallenge (solves on page load)
	AltChaClick bool `json:"altcha_click"`
	// optional for altcha_challenge_* commands: true rejects altcha cookies minted before the
	// command arrived, so clients that already passed must solve a new challenge
	AltChaForceNew bool `json:"altcha_force_new"`
	// required by rate_limit_ip, clamped to the configured caps on each request
	RequestsPerMinute *int64 `json:"requests_per_minute"`
}

func getDNetPartition(config *Config) int {
	if partition, ok := config.DNetToPartition[config.DNet]; ok {
		log.Printf("KAFKA: init using dnet %s maping to partition %d\n", config.DNet, partition)
		return partition
	} else {
		log.Printf("KAFKA: dnet %s not found in dnet_to_partition mapping, using partition 0\n", config.DNet)
	}
	return 0
}

func getDialer(config *Config) *kafka.Dialer {
	var tlsConfig *tls.Config

	if config.KafkaSslCert != "" {
		keypair, err := tls.LoadX509KeyPair(config.KafkaSslCert, config.KafkaSslKey)
		if err != nil {
			log.Fatalf("KAFKA: failed to load cert + key pair: %s", err)
		}

		caCert, err := os.ReadFile(config.KafkaSslCa)
		if err != nil {
			log.Fatalf("KAFKA: failed to read CA root: %s", err)
		}

		caCertPool := x509.NewCertPool()
		ok := caCertPool.AppendCertsFromPEM(caCert)
		if !ok {
			log.Fatalf("KAFKA: failed to parse CA root: %s", err)
		}

		tlsConfig = &tls.Config{
			Certificates:       []tls.Certificate{keypair},
			RootCAs:            caCertPool,
			InsecureSkipVerify: true, // XXX is this ok?
		}
	}

	// load() rejects bad SASL settings, so a loaded config never fails here
	saslMechanism, err := KafkaSASLMechanism(config.KafkaSaslMechanism, config.KafkaSaslUsername, config.KafkaSaslPassword)
	if err != nil {
		log.Fatalf("KAFKA: %s", err)
	}

	dialer := &kafka.Dialer{
		Timeout:       time.Duration(config.KafkaDialerTimeoutSeconds) * time.Second,
		KeepAlive:     time.Duration(config.KafkaDialerKeepAliveSeconds) * time.Second,
		DualStack:     true,
		TLS:           tlsConfig,
		SASLMechanism: saslMechanism,
	}
	return dialer
}

func RunKafkaReader(
	ctx context.Context,
	configHolder *ConfigHolder,
	decisionLists *DynamicDecisionLists,
) {
	// XXX this infinite loop is so we reconnect if we get dropped.
	for {
		config := configHolder.Get()

		log.Printf(
			"KAFKA: starting NewReader with config MinBytes: %d MaxBytes: %d MaxWaitMs: %d "+
				"Dialer TimeoutSeconds: %d KeepAliveSeconds: %d",
			config.KafkaMinBytes,
			config.KafkaMaxBytes,
			config.KafkaMaxWaitMs,
			config.KafkaDialerTimeoutSeconds,
			config.KafkaDialerKeepAliveSeconds,
		)

		r := kafka.NewReader(kafka.ReaderConfig{
			Brokers:     config.KafkaBrokers,
			StartOffset: kafka.LastOffset,
			Partition:   getDNetPartition(config),
			Topic:       config.KafkaCommandTopic,
			Dialer:      getDialer(config),
			MinBytes:    config.KafkaMinBytes,                                    // 1MB - batch
			MaxBytes:    config.KafkaMaxBytes,                                    // 10MB max fetch size
			MaxWait:     time.Duration(config.KafkaMaxWaitMs) * time.Millisecond, // 500ms max wait
		})
		defer r.Close()

		initialOffset := r.Offset()
		log.Printf("KAFKA: reader initial offset is %d", initialOffset)
		if initialOffset != kafka.LastOffset {
			r.SetOffset(kafka.LastOffset)
			log.Printf("KAFKA: reader set to last offset, now at %d", r.Offset())
		}
		log.Printf("KAFKA: NewReader started, log supressed unless debug or command.PrintLog = True")

		for {
			m, err := r.ReadMessage(ctx)

			if ctx.Err() != nil {
				return
			}

			if err != nil {
				log.Println("KAFKA: r.ReadMessage() failed:", err)
				break
			}

			// log.Printf("KAFKA: message at offset %d: %s = %s\n", m.Offset, string(m.Key), string(m.Value))

			command := commandMessage{}
			err = json.Unmarshal(m.Value, &command)
			if err != nil {
				log.Printf("KAFKA: Unmarshal failed %d: %s = %s\n", m.Offset, string(m.Key), string(m.Value))
				continue
			}

			if config.Debug || command.PrintLog {
				log.Printf("KAFKA: message %s (%d/%d) = N: %s, V: %s, S: %s: Src: %s, TTL: %d\n",
					string(m.Key), m.Offset, m.Partition, command.Name,
					command.Value, command.SessionId, command.Source, command.TTL)
			}

			handleCommand(
				configHolder.Get(),
				command,
				decisionLists,
			)
		}

		select {
		case <-ctx.Done():
			log.Println("KAFKA: context done, exiting kafka reader")
			return
		case <-time.After(5 * time.Second):
			log.Println("KAFKA: reconnecting to kafka reader")
			continue
		}
	}
}

func getBlockIpTtl(config *Config, host string) (blockIpTtl int) {
	blockIpTtl = config.BlockIPTtlSeconds
	if ttl, ok := config.SitesToBlockIPTtlSeconds[host]; ok {
		log.Printf("KAFKA: found site-specific block_ip ttl %s %d\n", host, ttl)
		blockIpTtl = ttl
	}
	return
}

func getBlockSessionTtl(config *Config, host string) (blockSessionTtl int) {
	blockSessionTtl = config.BlockSessionTtlSeconds
	if ttl, ok := config.SitesToBlockSessionTtlSeconds[host]; ok {
		log.Printf("KAFKA: found site-specific block_session ttl %s %d\n", host, ttl)
		blockSessionTtl = ttl
	}
	return
}

func handleCommand(
	config *Config,
	command commandMessage,
	decisionLists *DynamicDecisionLists,
) {
	// exempt a site from baskerville according to config
	if _, disabled := config.SitesToDisableBaskerville[command.Host]; disabled {
		if config.Debug {
			log.Printf("KAFKA: %s disabled baskerville, skipping %s\n", command.Host, command.Name)
		}
		return
	}

	isChallenge := strings.HasPrefix(command.Name, "challenge_") || strings.HasPrefix(command.Name, "altcha_challenge_")
	if isChallenge && config.IsAPIDomain(command.Host) {
		if config.Debug {
			log.Printf("KAFKA: %q is an API domain, skipping %s\n", command.Host, command.Name)
		}
		return
	}

	// altcha_challenge_* commands: altcha_click picks the one-click decision
	altchaDecision := AltChaChallenge
	if command.AltChaClick {
		altchaDecision = AltChaClickChallenge
	}

	// handle commands
	switch command.Name {
	case "challenge_ip":
		handleHostIPCommand(config, command, decisionLists, Challenge, config.ExpiringDecisionTtlSeconds)
		break
	case "block_ip":
		ttl := getBlockIpTtl(config, command.Host)
		handleHostIPCommand(config, command, decisionLists, NginxBlock, ttl)
		break
	case "challenge_subnet":
		handleSubnetCommand(config, command, decisionLists, Challenge, config.ExpiringDecisionTtlSeconds)
		break
	case "block_subnet":
		ttl := getBlockIpTtl(config, command.Host)
		handleSubnetCommand(config, command, decisionLists, NginxBlock, ttl)
		break
	case "challenge_session":
		handleSessionCommand(config, command, decisionLists, Challenge, config.ExpiringDecisionTtlSeconds)
		break
	case "block_session":
		ttl := getBlockSessionTtl(config, command.Host)
		handleSessionCommand(config, command, decisionLists, NginxBlock, ttl)
		break
	case "challenge_all":
		handleHostCommand(config, command, decisionLists, Challenge, config.ExpiringDecisionTtlSeconds)
		break
	case "challenge_ua":
		handleUACommand(config, command, decisionLists, Challenge, config.ExpiringDecisionTtlSeconds)
		break
	case "block_ua":
		handleUACommand(config, command, decisionLists, NginxBlock, config.BlockIPTtlSeconds)
		break
	case "altcha_challenge_ip":
		handleHostIPCommand(config, command, decisionLists, altchaDecision, config.ExpiringDecisionTtlSeconds)
		break
	case "altcha_challenge_subnet":
		handleSubnetCommand(config, command, decisionLists, altchaDecision, config.ExpiringDecisionTtlSeconds)
		break
	case "altcha_challenge_session":
		handleSessionCommand(config, command, decisionLists, altchaDecision, config.ExpiringDecisionTtlSeconds)
		break
	case "altcha_challenge_all":
		handleHostCommand(config, command, decisionLists, altchaDecision, config.ExpiringDecisionTtlSeconds)
		break
	case "altcha_challenge_ua":
		handleUACommand(config, command, decisionLists, altchaDecision, config.ExpiringDecisionTtlSeconds)
		break
	case "rate_limit_ip":
		handleRateLimitIPCommand(config, command, decisionLists)
		break
	case "clear_rules":
		handleClearRulesCommand(config, command, decisionLists)
		break
	default:
		if config.Debug {
			log.Printf("KAFKA: unrecognized command name: %s\n", command.Name)
		}
	}
}

// altchaOptionsFor is the AltCha settings to store with a decision from command: the command's
// altcha_max_number (clamped into range) and altcha_force_new for an AltChaChallenge or
// AltChaClickChallenge, otherwise the zero value (config defaults, any cookie accepted).
func altchaOptionsFor(command commandMessage, decision Decision) AltChaOptions {
	if !decision.IsAltCha() {
		return AltChaOptions{}
	}
	options := AltChaOptions{}
	if command.AltChaMaxNumber != nil {
		options.MaxNumber = ClampAltChaMaxNumber(*command.AltChaMaxNumber)
	}
	if command.AltChaForceNew {
		options.NotBefore = time.Now().UnixMilli()
	}
	return options
}

// maxHostLength is the longest DNS name, so a malformed host can't grow the ip+host list keys.
const maxHostLength = 253

// handleHostIPCommand handles challenge_ip, block_ip and altcha_challenge_ip: the decision
// applies to the ip only on command.Host, so a command about traffic to one site does not
// challenge or block the ip on the other sites behind this banjax (the 403s of a block still
// count towards too_many_403_ban_to_iptables_ban, which bans everywhere, as per-site blocks
// do). A command without a host is dropped rather than applied everywhere.
func handleHostIPCommand(
	config *Config,
	command commandMessage,
	decisionLists *DynamicDecisionLists,
	decision Decision,
	expireDuration int,
) {
	ip, ok := hostIPCommandTarget(command)
	if !ok {
		return
	}

	ttl := expireDuration
	if command.TTL > 0 {
		ttl = command.TTL
	}

	if config.Debug {
		log.Printf("KAFKA: handleHostIPCommand %s %s %s %d\n",
			command.Host, ip, decision, ttl)
	}

	decisionLists.UpdateByHostIp(
		config,
		ip,
		command.Host,
		time.Now().Add(time.Duration(ttl)*time.Second),
		decision,
		true, // from baskerville, provide to http_server to distinguish from regex
		altchaOptionsFor(command, decision),
	)
}

func hostIPCommandTarget(command commandMessage) (ip string, ok bool) {
	if command.Host == "" || len(command.Host) > maxHostLength {
		log.Printf("KAFKA: command host is empty or too long, skip %s for %q\n", command.Name, command.Value)
		return "", false
	}
	ip, ok = CanonicalIp(command.Value)
	if !ok {
		log.Printf("KAFKA: command value is not a valid ip, skip %s for %q\n", command.Name, command.Value)
		return "", false
	}
	return ip, true
}

func handleRateLimitIPCommand(config *Config, command commandMessage, decisionLists *DynamicDecisionLists) {
	ip, ok := hostIPCommandTarget(command)
	if !ok {
		return
	}
	if command.RequestsPerMinute == nil {
		log.Printf("KAFKA: command has no requests_per_minute, skip %s for %q\n", command.Name, command.Value)
		return
	}

	ttl := config.ExpiringDecisionTtlSeconds
	if command.TTL > 0 {
		ttl = command.TTL
	}

	if config.Debug {
		log.Printf("KAFKA: handleRateLimitIPCommand %s %s %d %d\n",
			command.Host, ip, *command.RequestsPerMinute, ttl)
	}

	decisionLists.UpdateRateLimit(
		config,
		ip,
		command.Host,
		time.Now().Add(time.Duration(ttl)*time.Second),
		*command.RequestsPerMinute,
	)
}

// handleSubnetCommand stores a decision for an IPv4 subnet in CIDR notation, so one command
// covers e.g. a botnet rotating through a /24 instead of one command per ip. Unlike the ip
// commands it applies on every host.
func handleSubnetCommand(
	config *Config,
	command commandMessage,
	decisionLists *DynamicDecisionLists,
	decision Decision,
	expireDuration int,
) {
	subnet, err := ParseSubnet(command.Value)
	if err != nil {
		log.Printf("KAFKA: command value is not a valid subnet: %s (%v)\n", command.Value, err)
		return
	}

	ttl := expireDuration
	if command.TTL > 0 {
		ttl = command.TTL
	}

	if config.Debug {
		log.Printf("KAFKA: handleSubnetCommand %s %s %s %d\n",
			command.Host, subnet, decision, ttl)
	}

	decisionLists.UpdateBySubnet(
		config,
		subnet,
		time.Now().Add(time.Duration(ttl)*time.Second),
		decision,
		true, // from baskerville, provide to http_server to distinguish from regex
		command.Host,
		altchaOptionsFor(command, decision),
	)
}

func handleSessionCommand(
	config *Config,
	command commandMessage,
	decisionLists *DynamicDecisionLists,
	decision Decision,
	expireDuration int,
) {
	// gin does urldecode on cookie, so we decode any possible urlencoded session id from kafka
	sessionIdDecoded, decodeErr := url.QueryUnescape(command.SessionId)
	if decodeErr != nil {
		log.Printf("KAFKA: fail to urldecode session_id %s, skip command\n", command.SessionId)
		return
	}

	ttl := expireDuration
	if command.TTL > 0 {
		ttl = command.TTL
	}

	if config.Debug {
		log.Printf("KAFKA: handleSessionCommand %s %s %s %s %d\n",
			command.Host, command.Value, sessionIdDecoded, decision, ttl)
	}

	decisionLists.UpdateBySessionId(
		config,
		command.Value,
		sessionIdDecoded,
		time.Now().Add(time.Duration(ttl)*time.Second),
		decision,
		true, // from baskerville, provide to http_server to distinguish from regex
		command.Host,
		altchaOptionsFor(command, decision),
	)
}

func handleHostCommand(
	config *Config,
	command commandMessage,
	decisionLists *DynamicDecisionLists,
	decision Decision,
	expireDuration int,
) {
	if command.Host == "" {
		log.Printf("KAFKA: command host is empty, skip %s\n", command.Name)
		return
	}

	ttl := expireDuration
	if command.TTL > 0 {
		ttl = command.TTL
	}

	if config.Debug {
		log.Printf("KAFKA: handleHostCommand %s %s %d\n", command.Host, decision, ttl)
	}

	decisionLists.UpdateByHost(
		config,
		command.Host,
		time.Now().Add(time.Duration(ttl)*time.Second),
		decision,
		true, // from baskerville, provide to http_server to distinguish from regex
		altchaOptionsFor(command, decision),
	)
}

func handleUACommand(
	config *Config,
	command commandMessage,
	decisionLists *DynamicDecisionLists,
	decision Decision,
	expireDuration int,
) {
	if command.UA == "" {
		log.Printf("KAFKA: command ua is empty, skip %s\n", command.Name)
		return
	}
	if command.Host == "" {
		log.Printf("KAFKA: command host is empty, skip %s for ua %s\n", command.Name, command.UA)
		return
	}

	ttl := expireDuration
	if command.TTL > 0 {
		ttl = command.TTL
	}

	if config.Debug {
		log.Printf("KAFKA: handleUACommand %s %s %s %d\n", command.Host, command.UA, decision, ttl)
	}

	decisionLists.UpdateByUA(
		config,
		command.UA,
		time.Now().Add(time.Duration(ttl)*time.Second),
		decision,
		true, // from baskerville, provide to http_server to distinguish from regex
		command.Host,
		altchaOptionsFor(command, decision),
	)
}

func handleClearRulesCommand(
	config *Config,
	command commandMessage,
	decisionLists *DynamicDecisionLists,
) {
	cleared := false

	if command.Host != "" {
		if config.Debug {
			log.Printf("KAFKA: clear_rules host %s\n", command.Host)
		}
		decisionLists.RemoveByHost(command.Host)
		cleared = true
	}

	if strings.Contains(command.Value, "/") {
		subnet, err := ParseSubnet(command.Value)
		if err != nil {
			log.Printf("KAFKA: clear_rules value is not a valid subnet: %s (%v)\n", command.Value, err)
		} else {
			if config.Debug {
				log.Printf("KAFKA: clear_rules subnet %s\n", subnet)
			}
			decisionLists.RemoveBySubnet(subnet)
			cleared = true
		}
	} else if command.Value != "" {
		// the ip commands store the canonical form; anything else is removed as given
		ip := command.Value
		if canonical, ok := CanonicalIp(ip); ok {
			ip = canonical
		}
		if config.Debug {
			log.Printf("KAFKA: clear_rules ip %s\n", ip)
		}
		decisionLists.RemoveByIp(ip)
		cleared = true
	}

	if command.SessionId != "" {
		// gin does urldecode on cookie, so we decode any possible urlencoded session id from kafka,
		// matching how handleSessionCommand stores it
		sessionIdDecoded, decodeErr := url.QueryUnescape(command.SessionId)
		if decodeErr != nil {
			log.Printf("KAFKA: fail to urldecode session_id %s, skip clearing session\n", command.SessionId)
		} else {
			if config.Debug {
				log.Printf("KAFKA: clear_rules session_id %s\n", sessionIdDecoded)
			}
			decisionLists.RemoveBySessionId(sessionIdDecoded)
			cleared = true
		}
	}

	if command.UA != "" {
		// with a host, only that host's ua decision is cleared, otherwise the ua on every host
		if config.Debug {
			log.Printf("KAFKA: clear_rules ua %s host %s\n", command.UA, command.Host)
		}
		decisionLists.RemoveByUA(command.UA, command.Host)
		cleared = true
	}

	if !cleared {
		log.Printf("KAFKA: clear_rules command has no host, value (ip or subnet), session_id, or ua, nothing to clear\n")
	}
}

type StatusMessage struct {
	Id        string `json:"id"`
	Name      string `json:"name"`
	Timestamp int    `json:"timestamp"`
}

func ReportStatusMessage(
	config *Config,
) {
	message := StatusMessage{
		Id:        config.Hostname,
		Name:      "status",
		Timestamp: int(time.Now().Unix()), // XXX
	}

	bytes, err := json.Marshal(message)
	if err != nil {
		log.Printf("KAFKA: error marshalling status message\n")
		return
	}
	sendBytesToMessageChan(bytes)
}

type PassedFailedBannedMessage struct {
	Id        string `json:"id"`
	Name      string `json:"name"` // XXX make this an enum
	ValueIp   string `json:"value_ip"`
	ValueSite string `json:"value_site"`
	Timestamp int    `json:"timestamp"`
}

// XXX gross. name is ip_passed_challenge, ip_failed_challenge, or ip_banned
func ReportPassedFailedBannedMessage(config *Config, name string, ip string, site string) {
	message := PassedFailedBannedMessage{
		Id:        config.Hostname,
		Name:      name,
		ValueIp:   ip,
		ValueSite: site,
		Timestamp: int(time.Now().Unix()), // XXX
	}

	bytes, err := json.Marshal(message)
	if err != nil {
		log.Printf("KAFKA: error marshalling %s message\n", name)
		return
	}
	sendBytesToMessageChan(bytes)
}

func sendBytesToMessageChan(bytes []byte) {
	// XXX seems weird
	once.Do(func() {
		messageChan = make(chan []byte)
	})
	// non-blocking send in case the RunKafkaWriter loop isn't receiving
	select {
	case messageChan <- bytes:
		// log.Println("put message on channel")
	default:
		// log.Println("KAFKA: did not put message on channel")
	}
}

// XXX weird?
var once sync.Once
var messageChan chan []byte

// current commands: status, ip_{passed,failed}_challenge, ip_banned, ip_in_database
func RunKafkaWriter(
	ctx context.Context,
	configHolder *ConfigHolder,
) {
	// XXX this infinite loop is so we reconnect if we get dropped.
	for {
		config := configHolder.Get()
		w := kafka.NewWriter(kafka.WriterConfig{
			Brokers: config.KafkaBrokers,
			Topic:   config.KafkaReportTopic,
			Dialer:  getDialer(config),
		})
		defer w.Close()

		log.Printf("KAFKA: NewWriter started")

		// XXX weird?
		once.Do(func() {
			messageChan = make(chan []byte)
		})

		for {
			msgBytes := <-messageChan
			// log.Println("got message from messageChan")

			err := w.WriteMessages(ctx,
				kafka.Message{
					Key:   []byte("some-key"),
					Value: msgBytes,
				},
			)

			if ctx.Err() != nil {
				return
			}

			if err != nil {
				log.Println("KAFKA: WriteMessages() failed:", err)
				break
			}

			// log.Println("WriteMessages() succeeded")

			// time.Sleep(2 * time.Second) // XXX just for testing at the moment
		}

		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second): // try to reconnect if we get dropped
			continue
		}
	}
}
