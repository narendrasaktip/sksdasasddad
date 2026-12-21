package db

import (
	"fmt"
	"testing"
	"time"
)

func TestGetByIDsForTaskDropsForeignTaskAssets(t *testing.T) {
	d, assets, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })

	stamp := time.Now().UnixNano()
	taskA, err := d.CreateTask(fmt.Sprintf("scope-task-a-%d", stamp), "goal A", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task A", d.DeleteTask(taskA.ID)) })
	taskB, err := d.CreateTask(fmt.Sprintf("scope-task-b-%d", stamp), "goal B", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task B", d.DeleteTask(taskB.ID)) })

	domA := fmt.Sprintf("a-%d.scope.test", stamp)
	domB := fmt.Sprintf("b-%d.scope.test", stamp)
	var idA, idB int64
	if err := d.QueryRow(`INSERT INTO assets(type,domain,root_domain,task_ids) VALUES('subdomain',$1,$1,ARRAY[$2]::bigint[]) RETURNING id`, domA, taskA.ID).Scan(&idA); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`INSERT INTO assets(type,domain,root_domain,task_ids) VALUES('subdomain',$1,$1,ARRAY[$2]::bigint[]) RETURNING id`, domB, taskB.ID).Scan(&idB); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM assets WHERE id IN ($1,$2)`, idA, idB) })

	got, err := assets.GetByIDsForTask(taskA.ID, []int64{idA, idB})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].ID != idA {
		t.Fatalf("GetByIDsForTask returned %+v, want only task A asset %d", got, idA)
	}
}
