package msfrpc

import (
	"context"
	"fmt"
)

func Version(ctx context.Context, rpc RPCCaller) (*VersionInfo, error) {
	res, err := rpc.Call(ctx, CoreVersion)
	if err != nil {
		return nil, err
	}
	m, err := asMap(res)
	if err != nil {
		return nil, err
	}
	return &VersionInfo{
		Version:     optString(m, "version"),
		RubyVersion: optString(m, "ruby"),
		APIVersion:  optString(m, "api"),
	}, nil
}

func ListJobs(ctx context.Context, rpc RPCCaller) (map[string]string, error) {
	res, err := rpc.Call(ctx, JobList)
	if err != nil {
		return nil, err
	}
	m, err := asMap(res)
	if err != nil {
		return nil, err
	}
	jobs := make(map[string]string, len(m))
	for k, v := range m {
		s, ok := v.(string)
		if !ok {
			return nil, fmt.Errorf("%w: expected job %s string", ErrUnexpectedResponse, k)
		}
		jobs[k] = s
	}
	return jobs, nil
}

func StopJob(ctx context.Context, rpc RPCCaller, jobID string) error {
	_, err := rpc.Call(ctx, JobStop, jobID)
	if err != nil && rpcErrorMessage(err, "Invalid Job") {
		return fmt.Errorf("%w: %s", ErrJobNotFound, jobID)
	}
	return err
}

type DB struct{ rpc RPCCaller }

func NewDB(rpc RPCCaller) *DB { return &DB{rpc: rpc} }

func dbOpts(opts map[string]any) map[string]any {
	if opts == nil {
		return map[string]any{}
	}
	return opts
}

func (db *DB) checkSuccess(ctx context.Context, action string, method Method, args ...any) error {
	res, err := db.rpc.Call(ctx, method, args...)
	if err != nil {
		return err
	}
	status, err := responseResultStatus(res)
	if err != nil {
		return err
	}
	if status != "success" {
		return fmt.Errorf("%s failed: %s", action, status)
	}
	return nil
}

func (db *DB) CurrentWorkspace(ctx context.Context) (string, error) {
	res, err := db.rpc.Call(ctx, DbCurrentWorkspace)
	if err != nil {
		if rpcErrorMessage(err, "Database Not Loaded") {
			return "", nil
		}
		return "", err
	}
	m, err := asMap(res)
	if err != nil {
		return "", err
	}
	return asString(m, "workspace")
}

func (db *DB) SetWorkspace(ctx context.Context, name string) error {
	return db.checkSuccess(ctx, fmt.Sprintf("set workspace %q", name), DbSetWorkspace, name)
}

func (db *DB) AddWorkspace(ctx context.Context, name string) error {
	return db.checkSuccess(ctx, fmt.Sprintf("add workspace %q", name), DbAddWorkspace, name)
}

func (db *DB) RemoveWorkspace(ctx context.Context, name string) error {
	return db.checkSuccess(ctx, fmt.Sprintf("remove workspace %q", name), DbDelWorkspace, name)
}

func (db *DB) Workspaces(ctx context.Context) ([]string, error) {
	res, err := db.rpc.Call(ctx, DbWorkspaces)
	if err != nil {
		if rpcErrorMessage(err, "Database Not Loaded") {
			return nil, nil
		}
		return nil, err
	}
	list, err := decodeList(res, "workspaces", func(m map[string]any) (*string, error) {
		name := optString(m, "name")
		return &name, nil
	})
	if err != nil {
		return nil, err
	}
	out := make([]string, len(list))
	for i, name := range list {
		out[i] = *name
	}
	return out, nil
}

func dbList[T any](ctx context.Context, db *DB, method Method, key string, opts map[string]any, parse func(map[string]any) (*T, error)) ([]*T, error) {
	res, err := db.rpc.Call(ctx, method, dbOpts(opts))
	if err != nil {
		if rpcErrorMessage(err, "Database Not Loaded") {
			return nil, nil
		}
		return nil, err
	}
	return decodeList(res, key, parse)
}

func (db *DB) Hosts(ctx context.Context, opts map[string]any) ([]*Host, error) {
	return dbList(ctx, db, DbHosts, "hosts", opts, func(m map[string]any) (*Host, error) {
		return &Host{
			Address: optString(m, "address"), Mac: optString(m, "mac"), Name: optString(m, "name"),
			State: optString(m, "state"), OSName: optString(m, "os_name"), OSFlavor: optString(m, "os_flavor"),
			OSVersion: optString(m, "os_version"), OSSP: optString(m, "os_sp"), OSLang: optString(m, "os_lang"),
			Purpose: optString(m, "purpose"), Info: optString(m, "info"), Comments: optString(m, "comments"),
			Scope: optString(m, "scope"), VirtualHost: optString(m, "virtual_host"), Arch: optString(m, "arch"),
		}, nil
	})
}

func (db *DB) Services(ctx context.Context, opts map[string]any) ([]*Service, error) {
	return dbList(ctx, db, DbServices, "services", opts, func(m map[string]any) (*Service, error) {
		port, err := optInt(m, "port")
		if err != nil {
			return nil, err
		}
		return &Service{
			Host: optString(m, "host"), Port: port, Proto: optString(m, "proto"),
			Name: optString(m, "name"), State: optString(m, "state"), Info: optString(m, "info"),
		}, nil
	})
}

func (db *DB) Creds(ctx context.Context, opts map[string]any) ([]*Credential, error) {
	return dbList(ctx, db, DbCreds, "creds", opts, func(m map[string]any) (*Credential, error) {
		port, err := optInt(m, "port")
		if err != nil {
			return nil, err
		}
		return &Credential{
			Host: optString(m, "host"), Port: port, Proto: optString(m, "proto"),
			Service: optString(m, "sname"), User: optString(m, "user"),
			Pass: optString(m, "pass"), Type: optString(m, "type"),
		}, nil
	})
}

func (db *DB) Loots(ctx context.Context, opts map[string]any) ([]*Loot, error) {
	return dbList(ctx, db, DbLoots, "loots", opts, func(m map[string]any) (*Loot, error) {
		return &Loot{
			Host: optString(m, "host"), Type: optString(m, "ltype"),
			Name: optString(m, "name"), Data: optString(m, "data"), Info: optString(m, "info"),
		}, nil
	})
}
