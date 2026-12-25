package api_test

import (
	"context"
	"fmt"
	"testing"

	"obsync/internal/store"
)

const everythingIsOld = int64(1) << 62

func (e *env) checkpoint(vault string, d device, id string) store.Checkpoint {
	e.t.Helper()
	var c store.Checkpoint
	e.do("POST", "/v1/vaults/"+vault+"/checkpoints", d.token, map[string]any{"id": id, "name_enc": randBytes(40)}, authHdr(vault)).expect(e.t, 201).json(e.t, &c)
	return c
}

func (e *env) dead(vault string) map[string]bool {
	e.t.Helper()
	ids, err := e.st.DeadBlobs(context.Background(), vault, everythingIsOld)
	if err != nil {
		e.t.Fatal(err)
	}
	out := map[string]bool{}
	for _, id := range ids {
		out[id] = true
	}
	return out
}

// A checkpoint keeps exactly the versions that were current when it was
// made, chunks included, however old they get, and lets them go when it is
// deleted.
func TestCheckpointKeepsItsVersions(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	v, a, _ := e.setup()
	for _, n := range []string{"v0", "v1", "v2", "v3", "c1", "c2"} {
		e.upload(v, a, hexID(n), blob(1, n)).expect(t, 201)
	}
	r0 := e.ops(v, a, put("f", str(hexID("v0")), 0)).Results[0]
	r1 := e.ops(v, a, put("f", str(hexID("v1")), r0.Seq)).Results[0]
	big := put("big", str(hexID("whole")), 0)
	big.Chunks = []string{hexID("c1"), hexID("c2")}
	rb := e.ops(v, a, big).Results[0]
	cp := e.checkpoint(v, a, hexID("cp"))
	if cp.Seq != rb.Seq || cp.DeviceID != a.id || cp.CreatedAt == 0 {
		t.Fatalf("checkpoint not at the head of the log: %+v, head %d", cp, rb.Seq)
	}
	r2 := e.ops(v, a, put("f", str(hexID("v2")), r1.Seq)).Results[0]
	e.ops(v, a, put("f", str(hexID("v3")), r2.Seq))
	e.ops(v, a, put("big", nil, rb.Seq))

	dead := e.dead(v)
	if len(dead) != 2 || !dead[hexID("v0")] || !dead[hexID("v2")] {
		t.Fatalf("want only v0 (before) and v2 (after) dead, got %v", dead)
	}
	for _, n := range []string{"v1", "c1", "c2"} {
		if gone, err := e.st.DeleteDeadBlob(ctx, v, hexID(n), everythingIsOld); gone || err != nil {
			t.Fatalf("%s is held by a checkpoint but was deleted (%v)", n, err)
		}
	}
	for id := range dead {
		if gone, err := e.st.DeleteDeadBlob(ctx, v, id, everythingIsOld); !gone || err != nil {
			t.Fatalf("dead blob kept: %v", err)
		}
	}

	var rs struct {
		Emitted int      `json:"emitted"`
		Skipped []string `json:"skipped_path_ids"`
	}
	e.do("POST", "/v1/vaults/"+v+"/restore", a.token, map[string]any{"checkpoint": hexID("cp")}, authHdr(v)).expect(t, 200).json(t, &rs)
	if rs.Emitted != 2 || len(rs.Skipped) != 0 {
		t.Fatalf("restore: %+v", rs)
	}
	f := e.changes(v, a, 0, "")
	last := map[string]string{}
	for _, o := range f.Ops {
		last[o.PathID] = ""
		if o.BlobID != nil {
			last[o.PathID] = *o.BlobID
		}
	}
	if last[hexID("f")] != hexID("v1") || last[hexID("big")] != hexID("whole") {
		t.Fatalf("wrong versions restored: %v", last)
	}

	// Restoring made v1 current again. Move on, drop the checkpoint, and it goes.
	head := f.Ops[len(f.Ops)-1].Seq
	for _, o := range f.Ops {
		if o.PathID == hexID("f") {
			head = o.Seq
		}
	}
	e.ops(v, a, put("f", str(hexID("v3")), head))
	if e.dead(v)[hexID("v1")] {
		t.Fatal("v1 dead while the checkpoint exists")
	}
	e.do("DELETE", "/v1/vaults/"+v+"/checkpoints/"+hexID("cp"), a.token, nil, authHdr(v)).expect(t, 204)
	if !e.dead(v)[hexID("v1")] {
		t.Fatal("v1 kept after its checkpoint was deleted")
	}
}

// Two writes in one millisecond are still told apart: a checkpoint is a
// position in the log, not a time.
func TestCheckpointIsAPositionNotATime(t *testing.T) {
	e := newEnv(t)
	v, a, _ := e.setup()
	base := int64(0)
	for i := 0; i < 20; i++ {
		before, after := hexID(fmt.Sprint("b", i)), hexID(fmt.Sprint("a", i))
		e.upload(v, a, before, blob(1, before)).expect(t, 201)
		e.upload(v, a, after, blob(1, after)).expect(t, 201)
		r := e.ops(v, a, put("f", &before, base)).Results[0]
		id := hexID(fmt.Sprint("cp", i))
		e.checkpoint(v, a, id)
		e.ops(v, a, put("f", &after, r.Seq))
		e.do("POST", "/v1/vaults/"+v+"/restore", a.token, map[string]any{"checkpoint": id}, authHdr(v)).expect(t, 200)
		f := e.changes(v, a, r.Seq, "")
		o := f.Ops[len(f.Ops)-1]
		if o.BlobID == nil || *o.BlobID != before {
			t.Fatalf("round %d restored the later write", i)
		}
		base = o.Seq
	}
}

func TestCheckpointAccessAndLimits(t *testing.T) {
	e := newEnv(t)
	v, a, b := e.setup()
	v2, a2, _ := e.setup()
	base := "/v1/vaults/" + v + "/checkpoints"
	id := hexID("x")
	body := map[string]any{"id": id, "name_enc": randBytes(40)}

	// Changing checkpoints needs the vault authority: deleting one can lose history.
	e.do("POST", base, a.token, body, nil).expect(t, 401)
	e.checkpoint(v, a, id)
	e.do("DELETE", base+"/"+id, a.token, nil, nil).expect(t, 401)
	// The id is the client's, bound into the encrypted name, so it cannot be reused.
	e.do("POST", base, a.token, body, authHdr(v)).expect(t, 409)
	for _, bad := range []map[string]any{
		{"id": "nope", "name_enc": randBytes(40)}, {"id": hexID("y")}, {"id": hexID("y"), "name_enc": randBytes(store.MaxOpaque + 1)},
	} {
		e.do("POST", base, a.token, bad, authHdr(v)).expect(t, 400)
	}
	// Every member sees them; another vault does not, and cannot restore to one.
	var l struct {
		Checkpoints []store.Checkpoint `json:"checkpoints"`
	}
	e.do("GET", base, b.token, nil, nil).expect(t, 200).json(t, &l)
	if len(l.Checkpoints) != 1 || l.Checkpoints[0].ID != id || len(l.Checkpoints[0].NameEnc) != 40 {
		t.Fatalf("list: %+v", l)
	}
	e.do("POST", "/v1/vaults/"+v2+"/restore", a2.token, map[string]any{"checkpoint": id}, authHdr(v2)).expect(t, 404)
	e.do("DELETE", "/v1/vaults/"+v2+"/checkpoints/"+id, a2.token, nil, authHdr(v2)).expect(t, 404)
	// One or the other, not both and not neither.
	for _, bad := range []map[string]any{{}, {"at": 5, "checkpoint": id}} {
		e.do("POST", "/v1/vaults/"+v+"/restore", a.token, bad, authHdr(v)).expect(t, 400)
	}
	for i := 1; i < store.MaxCheckpoints; i++ {
		e.checkpoint(v, a, hexID(fmt.Sprint("n", i)))
	}
	e.do("POST", base, a.token, map[string]any{"id": hexID("over"), "name_enc": randBytes(40)}, authHdr(v)).expect(t, 400)
}
