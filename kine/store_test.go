// Copyright 2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package kine

import (
	"context"
	"encoding/json"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hanzoai/ha"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/encoding/protowire"
)

func TestStoreRangeTxnAndWatchPrefix(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var rev int64
	kvMap := map[string]pbKeyValue{}
	var watchSubs []chan pbKeyValue

	encodeHeader := func(r int64) []byte {
		var h []byte
		h = protowire.AppendTag(h, 3, protowire.VarintType)
		h = protowire.AppendVarint(h, uint64(r))
		return h
	}
	encodeKV := func(kv pbKeyValue) []byte {
		var b []byte
		b = protowire.AppendTag(b, 1, protowire.BytesType)
		b = protowire.AppendBytes(b, kv.key)
		b = protowire.AppendTag(b, 3, protowire.VarintType)
		b = protowire.AppendVarint(b, uint64(kv.modRevision))
		b = protowire.AppendTag(b, 5, protowire.BytesType)
		b = protowire.AppendBytes(b, kv.value)
		return b
	}
	encodeRangeResp := func(r int64, kvs ...pbKeyValue) []byte {
		var out []byte
		out = protowire.AppendTag(out, 1, protowire.BytesType)
		out = protowire.AppendBytes(out, encodeHeader(r))
		for _, kv := range kvs {
			out = protowire.AppendTag(out, 2, protowire.BytesType)
			out = protowire.AppendBytes(out, encodeKV(kv))
		}
		return out
	}

	type kvSvc interface{}
	type watchSvc interface{}
	srv := grpc.NewServer(grpc.ForceServerCodec(rawCodec{}))
	srv.RegisterService(&grpc.ServiceDesc{
		ServiceName: "etcdserverpb.KV",
		HandlerType: (*kvSvc)(nil),
		Methods: []grpc.MethodDesc{
			{
				MethodName: "Range",
				Handler: func(_ any, _ context.Context, dec func(any) error, _ grpc.UnaryServerInterceptor) (any, error) {
					var req rawBytes
					if err := dec(&req); err != nil {
						return nil, err
					}
					var key string
					b := []byte(req)
					for len(b) > 0 {
						num, typ, n := protowire.ConsumeTag(b)
						b = b[n:]
						if num == 1 && typ == protowire.BytesType {
							v, m := protowire.ConsumeBytes(b)
							key = string(v)
							b = b[m:]
						} else {
							m := protowire.ConsumeFieldValue(num, typ, b)
							b = b[m:]
						}
					}
					mu.Lock()
					defer mu.Unlock()
					if kv, ok := kvMap[key]; ok {
						return rawBytes(encodeRangeResp(rev, kv)), nil
					}
					return rawBytes(encodeRangeResp(rev)), nil
				},
			},
			{
				MethodName: "Txn",
				Handler: func(_ any, _ context.Context, dec func(any) error, _ grpc.UnaryServerInterceptor) (any, error) {
					var req rawBytes
					if err := dec(&req); err != nil {
						return nil, err
					}
					var cmpKey string
					var cmpMod int64
					var putVal []byte
					b := []byte(req)
					for len(b) > 0 {
						num, typ, n := protowire.ConsumeTag(b)
						b = b[n:]
						v, m := protowire.ConsumeBytes(b)
						b = b[m:]
						if num == 1 && typ == protowire.BytesType {
							cb := v
							for len(cb) > 0 {
								cn, ct, k := protowire.ConsumeTag(cb)
								cb = cb[k:]
								switch {
								case cn == 3 && ct == protowire.BytesType:
									cv, l := protowire.ConsumeBytes(cb)
									cmpKey = string(cv)
									cb = cb[l:]
								case cn == 6 && ct == protowire.VarintType:
									cv, l := protowire.ConsumeVarint(cb)
									cmpMod = int64(cv)
									cb = cb[l:]
								default:
									l := protowire.ConsumeFieldValue(cn, ct, cb)
									cb = cb[l:]
								}
							}
						} else if num == 2 && typ == protowire.BytesType {
							opb := v
							for len(opb) > 0 {
								on, ot, k := protowire.ConsumeTag(opb)
								opb = opb[k:]
								if on == 2 && ot == protowire.BytesType {
									pv, l := protowire.ConsumeBytes(opb)
									opb = opb[l:]
									pb := pv
									for len(pb) > 0 {
										pn, pt, j := protowire.ConsumeTag(pb)
										pb = pb[j:]
										if pn == 2 && pt == protowire.BytesType {
											vv, q := protowire.ConsumeBytes(pb)
											putVal = append([]byte(nil), vv...)
											pb = pb[q:]
										} else {
											q := protowire.ConsumeFieldValue(pn, pt, pb)
											pb = pb[q:]
										}
									}
								} else {
									l := protowire.ConsumeFieldValue(on, ot, opb)
									opb = opb[l:]
								}
							}
						}
					}

					mu.Lock()
					defer mu.Unlock()
					cur, exists := kvMap[cmpKey]
					curRev := int64(0)
					if exists {
						curRev = cur.modRevision
					}
					var resp []byte
					if curRev == cmpMod {
						rev++
						kv := pbKeyValue{key: []byte(cmpKey), modRevision: rev, value: putVal}
						kvMap[cmpKey] = kv
						for _, ch := range watchSubs {
							select {
							case ch <- kv:
							default:
							}
						}
						resp = protowire.AppendTag(resp, 1, protowire.BytesType)
						resp = protowire.AppendBytes(resp, encodeHeader(rev))
						resp = protowire.AppendTag(resp, 2, protowire.VarintType)
						resp = protowire.AppendVarint(resp, 1)
					} else {
						resp = protowire.AppendTag(resp, 1, protowire.BytesType)
						resp = protowire.AppendBytes(resp, encodeHeader(rev))
						var rop []byte
						rop = protowire.AppendTag(rop, 1, protowire.BytesType)
						rop = protowire.AppendBytes(rop, encodeRangeResp(rev, cur))
						resp = protowire.AppendTag(resp, 3, protowire.BytesType)
						resp = protowire.AppendBytes(resp, rop)
					}
					return rawBytes(resp), nil
				},
			},
		},
	}, struct{}{})

	srv.RegisterService(&grpc.ServiceDesc{
		ServiceName: "etcdserverpb.Watch",
		HandlerType: (*watchSvc)(nil),
		Streams: []grpc.StreamDesc{
			{
				StreamName:    "Watch",
				ServerStreams: true,
				ClientStreams: true,
				Handler: func(_ any, stream grpc.ServerStream) error {
					var req rawBytes
					if err := stream.RecvMsg(&req); err != nil {
						return err
					}
					// Send created ack.
					var ack []byte
					ack = protowire.AppendTag(ack, 3, protowire.VarintType)
					ack = protowire.AppendVarint(ack, 1)
					if err := stream.SendMsg(rawBytes(ack)); err != nil {
						return err
					}
					ch := make(chan pbKeyValue, 8)
					mu.Lock()
					watchSubs = append(watchSubs, ch)
					mu.Unlock()
					for {
						select {
						case <-stream.Context().Done():
							return nil
						case kv := <-ch:
							if !strings.HasPrefix(string(kv.key), "/hanzo/ha/") {
								continue
							}
							var ev []byte
							ev = protowire.AppendTag(ev, 2, protowire.BytesType)
							ev = protowire.AppendBytes(ev, encodeKV(kv))
							var wr []byte
							wr = protowire.AppendTag(wr, 11, protowire.BytesType)
							wr = protowire.AppendBytes(wr, ev)
							if err := stream.SendMsg(rawBytes(wr)); err != nil {
								return err
							}
						}
					}
				},
			},
		},
	}, struct{}{})

	go func() { _ = srv.Serve(ln) }()
	defer srv.Stop()

	store := NewStore([]string{ln.Addr().String()})
	defer store.Close()

	// Start prefix watch BEFORE writing.
	wctx, wcancel := context.WithCancel(context.Background())
	defer wcancel()
	watchCh, err := store.WatchPrefix(wctx, "/hanzo/ha/")
	if err != nil {
		t.Fatalf("WatchPrefix failed: %v", err)
	}
	time.Sleep(50 * time.Millisecond)

	// Create CAS at epoch 1 -> must trigger WatchEvent immediately!
	l1 := ha.WriterLease{Node: "dgx", IP: "10.0.0.19", Epoch: 1, ExpiresAt: time.Now().UTC().Add(15 * time.Second)}
	ok, created, err := store.Create(context.Background(), "/hanzo/ha/pg/writer", l1)
	if err != nil || !ok || created.ModRev != 1 {
		t.Fatalf("Create failed: ok=%v rec=%+v err=%v", ok, created, err)
	}

	select {
	case ev := <-watchCh:
		if ev.Err != nil || ev.Key != "/hanzo/ha/pg/writer" || ev.Record.Lease.Node != "dgx" || ev.Record.Lease.Epoch != 1 {
			raw, _ := json.Marshal(ev)
			t.Fatalf("unexpected WatchEvent: %s", raw)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for gRPC WatchPrefix event")
	}

	// Verify Get matches.
	got, err := store.Get(context.Background(), "/hanzo/ha/pg/writer")
	if err != nil || !got.Exists || got.Lease.Node != "dgx" {
		t.Fatalf("unexpected Get: %+v err=%v", got, err)
	}
}
