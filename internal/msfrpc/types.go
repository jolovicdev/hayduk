package msfrpc

import (
	"context"
	"errors"
)

var (
	ErrNotAuthenticated   = errors.New("not authenticated")
	ErrInvalidOption      = errors.New("invalid module option")
	ErrSessionNotFound    = errors.New("session not found")
	ErrConsoleNotFound    = errors.New("console not found")
	ErrJobNotFound        = errors.New("job not found")
	ErrUnexpectedResponse = errors.New("unexpected rpc response")
	ErrCommandTimeout     = errors.New("command timeout")
	ErrRPC                = errors.New("rpc error")
)

type RPCError struct {
	Class   string
	Message string
}

func (e *RPCError) Error() string {
	if e == nil {
		return ""
	}
	if e.Class == "" {
		return e.Message
	}
	return e.Class + ": " + e.Message
}

func (e *RPCError) Unwrap() error { return ErrRPC }

type Method string

const (
	AuthLogin  Method = "auth.login"
	AuthLogout Method = "auth.logout"

	ConsoleCreate  Method = "console.create"
	ConsoleDestroy Method = "console.destroy"
	ConsoleRead    Method = "console.read"
	ConsoleWrite   Method = "console.write"
	ConsoleTabs    Method = "console.tabs"

	CoreVersion Method = "core.version"

	DbHosts            Method = "db.hosts"
	DbServices         Method = "db.services"
	DbWorkspaces       Method = "db.workspaces"
	DbCurrentWorkspace Method = "db.current_workspace"
	DbSetWorkspace     Method = "db.set_workspace"
	DbDelWorkspace     Method = "db.del_workspace"
	DbAddWorkspace     Method = "db.add_workspace"
	DbReportHost       Method = "db.report_host"
	DbReportService    Method = "db.report_service"
	DbDelHost          Method = "db.del_host"
	DbLoots            Method = "db.loots"
	DbCreds            Method = "db.creds"
	DbImportData       Method = "db.import_data"

	JobList Method = "job.list"
	JobStop Method = "job.stop"

	ModuleExploits                  Method = "module.exploits"
	ModuleEvasion                   Method = "module.evasion"
	ModuleAuxiliary                 Method = "module.auxiliary"
	ModulePayloads                  Method = "module.payloads"
	ModuleEncoders                  Method = "module.encoders"
	ModuleNops                      Method = "module.nops"
	ModulePost                      Method = "module.post"
	ModuleOptions                   Method = "module.options"
	ModuleInfo                      Method = "module.info"
	ModuleCompatiblePayloads        Method = "module.compatible_payloads"
	ModuleCompatibleEvasionPayloads Method = "module.compatible_evasion_payloads"
	ModuleCompatibleSessions        Method = "module.compatible_sessions"
	ModuleExecute                   Method = "module.execute"

	SessionList                          Method = "session.list"
	SessionStop                          Method = "session.stop"
	SessionShellRead                     Method = "session.shell_read"
	SessionShellWrite                    Method = "session.shell_write"
	SessionShellUpgrade                  Method = "session.shell_upgrade"
	SessionMeterpreterRead               Method = "session.meterpreter_read"
	SessionMeterpreterWrite              Method = "session.meterpreter_write"
	SessionMeterpreterRunSingle          Method = "session.meterpreter_run_single"
	SessionMeterpreterDirectorySeparator Method = "session.meterpreter_directory_separator"
	SessionCompatibleModules             Method = "session.compatible_modules"
)

type ModuleType string

const (
	ExploitModuleType   ModuleType = "exploit"
	PayloadModuleType   ModuleType = "payload"
	AuxiliaryModuleType ModuleType = "auxiliary"
	PostModuleType      ModuleType = "post"
	EncoderModuleType   ModuleType = "encoder"
	NopModuleType       ModuleType = "nop"
	EvasionModuleType   ModuleType = "evasion"
)

type RPCCaller interface {
	Call(ctx context.Context, method Method, args ...any) (any, error)
}

type VersionInfo struct {
	Version     string
	RubyVersion string
	APIVersion  string
}

type Console struct {
	ID     string
	Prompt string
	Busy   bool
}

type ConsoleReadResult struct {
	Data   string
	Prompt string
	Busy   bool
}

type Session struct {
	Type        string
	TunnelLocal string
	TunnelPeer  string
	ViaExploit  string
	ViaPayload  string
	Desc        string
	Info        string
	Workspace   string
	SessionHost string
	SessionPort int
	TargetHost  string
	Username    string
	UUID        string
	ExploitUUID string
}

type Job struct {
	ID   string
	Name string
}

type ModuleReference struct {
	Type  string
	Value string
}

type MsfModuleInfo struct {
	Name        string
	Description string
	License     string
	FilePath    string
	Version     string
	Rank        string
	Targets     []string
	References  []ModuleReference
	Authors     []string
}

type ModuleOption struct {
	Type     string
	Required bool
	Advanced bool
	Evasion  bool
	Desc     string
	Default  any
	Enums    []string
}

type ModuleExecuteResult struct {
	JobID    int
	HasJobID bool
	UUID     string
	Payload  string
}

type Host struct {
	Address     string
	Mac         string
	Name        string
	State       string
	OSName      string
	OSFlavor    string
	OSVersion   string
	OSSP        string
	OSLang      string
	Purpose     string
	Info        string
	Comments    string
	Scope       string
	VirtualHost string
	Arch        string
}

type Service struct {
	Host  string
	Port  int
	Proto string
	Name  string
	State string
	Info  string
}

type Credential struct {
	Host    string
	Port    int
	Proto   string
	Service string
	User    string
	Pass    string
	Type    string
}

type Loot struct {
	Host string
	Type string
	Name string
	Data string
	Info string
}
