package frr

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/ioplane/georoute/internal/cover"
	"github.com/ioplane/georoute/internal/telemetry"
)

func (tx *transaction) nftCommand(ctx context.Context, input string, args ...string) ([]byte, error) {
	timeout := tx.cfg.NftTimeout
	if timeout <= 0 {
		timeout = DefaultNftTimeout
	}
	binary := tx.cfg.NftBinary
	if binary == "" {
		binary = DefaultNftBinary
	}
	cmdCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	out, err := tx.run(cmdCtx, input, binary, args...)
	if err = errors.Join(err, cmdCtx.Err()); err != nil {
		return nil, fmt.Errorf("nft %s: %w", strings.Join(args, " "), err)
	}

	return out, nil
}

func (tx *transaction) runNftPhase(
	ctx context.Context,
	logger *slog.Logger,
	m *telemetry.Metrics,
	target networks,
) error {
	start := time.Now()
	err := tx.applyNft(ctx, tx.nftBatch)
	if err == nil {
		err = tx.verifyNft(ctx, target)
	}
	if m != nil {
		result := telemetry.ResultSuccess
		if err != nil {
			result = telemetry.ResultError
		}
		m.ObserveNftApplyContext(ctx, result, time.Since(start))
	}
	if err != nil {
		return fmt.Errorf("apply nft: %w", err)
	}
	logger.Info("nft sets updated",
		slog.String("v4_set", tx.cfg.NftSetV4), slog.Int("v4_count", len(target[ipv4])),
		slog.String("v6_set", tx.cfg.NftSetV6), slog.Int("v6_count", len(target[ipv6])),
		slog.Duration("duration", time.Since(start)))

	return nil
}

func (tx *transaction) renderNft(sets networks) string {
	var script strings.Builder
	for i, name := range [familyCount]string{tx.cfg.NftSetV4, tx.cfg.NftSetV6} {
		script.WriteString("flush set " + nftTable + " " + name + "\n")
		if len(sets[i]) > 0 {
			script.WriteString("add element " + nftTable + " " + name + " { " + cover.JoinCSV(sets[i]) + " }\n")
		}
	}

	return script.String()
}

func (tx *transaction) applyNft(ctx context.Context, batch string) error {
	_, err := tx.nftCommand(ctx, batch, "-f", "-")

	return err
}

func (tx *transaction) readNft(ctx context.Context) (networks, error) {
	var sets networks
	var errs [familyCount]error
	for i, name := range [familyCount]string{tx.cfg.NftSetV4, tx.cfg.NftSetV6} {
		raw, err := tx.nftCommand(ctx, "", "-j", "list", "set", "inet", "pbr", name)
		if err == nil {
			sets[i], err = parseNftSet(raw, name, i == ipv4)
		}
		if err != nil {
			errs[i] = fmt.Errorf("snapshot nft set %s: %w", name, err)
		}
	}
	if err := errors.Join(errs[:]...); err != nil {
		return networks{}, err
	}

	return sets, nil
}

const maxSetPrefixes = 100_000

type nftSet struct {
	Family string          `json:"family"`
	Table  string          `json:"table"`
	Name   string          `json:"name"`
	Type   string          `json:"type"`
	Flags  []string        `json:"flags"`
	Elem   json.RawMessage `json:"elem"`
}

func decodeSet(raw []byte) (*nftSet, error) {
	var doc struct {
		Nftables []struct {
			Set      *nftSet         `json:"set"`
			Metainfo json.RawMessage `json:"metainfo"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("decode nft listing: %w", err)
	}
	var set *nftSet
	for _, item := range doc.Nftables {
		if item.Set == nil && item.Metainfo != nil {
			continue
		}
		if item.Set == nil || set != nil || item.Metainfo != nil {
			return nil, ErrInvalidConfig
		}
		set = item.Set
	}
	if set == nil {
		return nil, ErrInvalidConfig
	}

	return set, nil
}

func parseNftSet(raw []byte, name string, v4 bool) ([]netip.Prefix, error) {
	set, err := decodeSet(raw)
	if err != nil {
		return nil, err
	}
	wantType := "ipv6_addr"
	if v4 {
		wantType = "ipv4_addr"
	}
	if set.Family != "inet" || set.Table != "pbr" || set.Name != name || set.Type != wantType ||
		!slices.Equal(set.Flags, []string{"interval"}) {
		return nil, ErrInvalidConfig
	}

	if set.Elem == nil {
		return []netip.Prefix{}, nil
	}

	return parseElements(set.Elem, v4)
}

func parseElements(raw json.RawMessage, v4 bool) ([]netip.Prefix, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if token, err := dec.Token(); err != nil || token != json.Delim('[') {
		return nil, ErrInvalidConfig
	}
	var all []netip.Prefix
	for dec.More() {
		var elem json.RawMessage
		if err := dec.Decode(&elem); err != nil {
			return nil, fmt.Errorf("decode nft element: %w", err)
		}
		ps, err := nftElement(elem)
		if err != nil {
			return nil, err
		}
		if len(all)+len(ps) > maxSetPrefixes {
			return nil, ErrInvalidConfig
		}
		all = append(all, ps...)
	}

	return nftCover(all, v4)
}

func nftCover(ps []netip.Prefix, v4 bool) ([]netip.Prefix, error) {
	for _, p := range ps {
		if !validPrefix(p, v4) {
			return nil, ErrInvalidConfig
		}
	}
	result := cover.Aggregate(ps)
	if err := cover.RejectZeroLength(result, "nft set"); err != nil {
		return nil, fmt.Errorf("invalid nft interval: %w", err)
	}

	return result, nil
}

func nftElement(raw json.RawMessage) ([]netip.Prefix, error) {
	if len(raw) > 0 && raw[0] == '"' {
		var addr netip.Addr
		if err := json.Unmarshal(raw, &addr); err != nil || !addr.IsValid() || addr.Zone() != "" {
			return nil, ErrInvalidConfig
		}

		return []netip.Prefix{netip.PrefixFrom(addr, addr.BitLen())}, nil
	}
	var elem struct {
		Prefix *struct {
			Addr netip.Addr `json:"addr"`
			Len  int        `json:"len"`
		} `json:"prefix"`
		Range []netip.Addr `json:"range"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&elem); err != nil {
		return nil, fmt.Errorf("decode nft element: %w", err)
	}
	if p := elem.Prefix; p != nil && elem.Range == nil && p.Addr.Zone() == "" {
		return []netip.Prefix{netip.PrefixFrom(p.Addr, p.Len)}, nil
	}
	if elem.Prefix != nil {
		return nil, ErrInvalidConfig
	}

	return nftRange(elem.Range)
}

func nftRange(addrs []netip.Addr) ([]netip.Prefix, error) {
	const endpoints = 2
	if len(addrs) != endpoints || addrs[0].Zone() != "" || addrs[1].Zone() != "" {
		return nil, ErrInvalidConfig
	}
	ps := cover.RangeToCIDRs(addrs[0], addrs[1])
	if len(ps) == 0 {
		return nil, ErrInvalidConfig
	}

	return ps, nil
}
