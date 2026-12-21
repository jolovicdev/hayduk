package msfrpc

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"sync"
)

var moduleListMethods = map[ModuleType]Method{
	ExploitModuleType:   ModuleExploits,
	PayloadModuleType:   ModulePayloads,
	AuxiliaryModuleType: ModuleAuxiliary,
	PostModuleType:      ModulePost,
	EncoderModuleType:   ModuleEncoders,
	NopModuleType:       ModuleNops,
	EvasionModuleType:   ModuleEvasion,
}

func ListModules(ctx context.Context, rpc RPCCaller, modType ModuleType) ([]string, error) {
	method, ok := moduleListMethods[modType]
	if !ok {
		return nil, fmt.Errorf("%w: unknown module type %q", ErrUnexpectedResponse, modType)
	}
	res, err := rpc.Call(ctx, method)
	if err != nil {
		return nil, err
	}
	return asStringSlice(res, "modules")
}

func GetModuleInfo(ctx context.Context, rpc RPCCaller, modType ModuleType, name string) (*MsfModuleInfo, error) {
	info, _, err := fetchModuleInfo(ctx, rpc, modType, name)
	return info, err
}

func fetchModuleInfo(ctx context.Context, rpc RPCCaller, modType ModuleType, name string) (*MsfModuleInfo, map[string]any, error) {
	res, err := rpc.Call(ctx, ModuleInfo, string(modType), name)
	if err != nil {
		return nil, nil, err
	}
	data, err := asMap(res)
	if err != nil {
		return nil, nil, err
	}
	info := &MsfModuleInfo{
		Name:        optString(data, "name"),
		Description: optString(data, "description"),
		License:     optString(data, "license"),
		FilePath:    optString(data, "filepath"),
		Version:     optString(data, "version"),
		Rank:        optString(data, "rank"),
	}
	if rawAuthors, ok := data["authors"].([]any); ok {
		info.Authors = make([]string, 0, len(rawAuthors))
		for i, a := range rawAuthors {
			s, ok := a.(string)
			if !ok {
				return nil, nil, fmt.Errorf("%w: authors[%d] must be a string", ErrUnexpectedResponse, i)
			}
			info.Authors = append(info.Authors, s)
		}
	}
	if rawTargets, ok := data["targets"].(map[string]any); ok {
		indices := make([]int, 0, len(rawTargets))
		byIndex := make(map[int]string, len(rawTargets))
		for key, rawName := range rawTargets {
			idx, err := strconv.Atoi(key)
			if err != nil {
				return nil, nil, fmt.Errorf("%w: target key %q must be an index", ErrUnexpectedResponse, key)
			}
			tname, ok := rawName.(string)
			if !ok {
				return nil, nil, fmt.Errorf("%w: target %d must be a string", ErrUnexpectedResponse, idx)
			}
			indices = append(indices, idx)
			byIndex[idx] = tname
		}
		slices.Sort(indices)
		info.Targets = make([]string, len(indices))
		for i, idx := range indices {
			info.Targets[i] = byIndex[idx]
		}
	}
	if rawRefs, ok := data["references"].([]any); ok {
		info.References = make([]ModuleReference, 0, len(rawRefs))
		for i, r := range rawRefs {
			pair, ok := r.([]any)
			if !ok || len(pair) < 2 {
				return nil, nil, fmt.Errorf("%w: references[%d] must be a pair", ErrUnexpectedResponse, i)
			}
			rt, ok1 := pair[0].(string)
			if !ok1 {
				return nil, nil, fmt.Errorf("%w: references[%d] type must be a string", ErrUnexpectedResponse, i)
			}
			rv, ok2 := pair[1].(string)
			if !ok2 {
				return nil, nil, fmt.Errorf("%w: references[%d] value must be a string", ErrUnexpectedResponse, i)
			}
			info.References = append(info.References, ModuleReference{Type: rt, Value: rv})
		}
	}
	if info.Name == "" || info.Rank == "" {
		return nil, nil, fmt.Errorf("%w: missing module name or rank", ErrUnexpectedResponse)
	}
	return info, data, nil
}

func CompatiblePayloads(ctx context.Context, rpc RPCCaller, name string) ([]string, error) {
	return CompatiblePayloadsFor(ctx, rpc, ExploitModuleType, name)
}

func CompatiblePayloadsFor(ctx context.Context, rpc RPCCaller, modType ModuleType, name string) ([]string, error) {
	method := ModuleCompatiblePayloads
	if modType == EvasionModuleType {
		method = ModuleCompatibleEvasionPayloads
	}
	res, err := rpc.Call(ctx, method, name)
	if err != nil {
		return nil, err
	}
	return asStringSlice(res, "payloads")
}

func ExecuteModule(ctx context.Context, rpc RPCCaller, modType ModuleType, name string, options map[string]any) (*ModuleExecuteResult, error) {
	res, err := rpc.Call(ctx, ModuleExecute, string(modType), name, scalarOptions(options))
	if err != nil {
		return nil, err
	}
	m, err := asMap(res)
	if err != nil {
		return nil, err
	}
	jobID := -1
	hasJobID := false
	if raw, ok := m["job_id"]; ok && raw != nil {
		id, err := optInt(m, "job_id")
		if err != nil {
			return nil, err
		}
		jobID = id
		hasJobID = true
	}
	return &ModuleExecuteResult{
		JobID:    jobID,
		HasJobID: hasJobID,
		UUID:     optString(m, "uuid"),
		Payload:  optString(m, "payload"),
	}, nil
}

// scalarOptions strips non-scalar defaults (such as AutoLoadExtensions lists)
// because module.execute rejects structured option values.
func scalarOptions(options map[string]any) map[string]any {
	out := make(map[string]any, len(options))
	for k, v := range options {
		switch v.(type) {
		case nil, string, bool,
			int, int8, int16, int32, int64,
			uint, uint8, uint16, uint32, uint64, uintptr,
			float32, float64:
			out[k] = v
		}
	}
	return out
}

type Module struct {
	rpc        RPCCaller
	ModuleType ModuleType
	Name       string
	Info       *MsfModuleInfo
	options    map[string]*ModuleOption
	runOptions map[string]any
	mu         sync.RWMutex
}

func LoadModule(ctx context.Context, rpc RPCCaller, modType ModuleType, name string) (*Module, error) {
	mod := &Module{
		rpc:        rpc,
		ModuleType: modType,
		Name:       name,
		runOptions: make(map[string]any),
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	// module.info embeds options for non-evasion modules; evasion modules need
	// module.options for per-option evasion flags omitted from module.info.
	if modType == EvasionModuleType {
		type optRes struct {
			raw any
			err error
		}
		ch := make(chan optRes, 1)
		go func() {
			raw, err := rpc.Call(ctx, ModuleOptions, string(modType), name)
			ch <- optRes{raw: raw, err: err}
		}()
		info, _, err := fetchModuleInfo(ctx, rpc, modType, name)
		if err != nil {
			cancel()
			return nil, err
		}
		r := <-ch
		if r.err != nil {
			return nil, r.err
		}
		optsMap, err := asMap(r.raw)
		if err != nil {
			return nil, err
		}
		if err := mod.parseOptions(optsMap); err != nil {
			return nil, err
		}
		mod.Info = info
		return mod, nil
	}

	info, raw, err := fetchModuleInfo(ctx, rpc, modType, name)
	if err != nil {
		return nil, err
	}
	optsMap, ok := raw["options"].(map[string]any)
	if !ok {
		optRaw, err := rpc.Call(ctx, ModuleOptions, string(modType), name)
		if err != nil {
			return nil, err
		}
		optsMap, err = asMap(optRaw)
		if err != nil {
			return nil, err
		}
	}
	if err := mod.parseOptions(optsMap); err != nil {
		return nil, err
	}
	mod.Info = info
	return mod, nil
}

func (m *Module) parseOptions(rawOptions map[string]any) error {
	m.options = make(map[string]*ModuleOption, len(rawOptions))
	for key, val := range rawOptions {
		om, ok := val.(map[string]any)
		if !ok {
			return fmt.Errorf("%w: option %s must be a map", ErrUnexpectedResponse, key)
		}
		opt := &ModuleOption{}
		if rawType, ok := om["type"]; ok && rawType != nil {
			s, ok := rawType.(string)
			if !ok {
				return fmt.Errorf("%w: option %s type must be a string", ErrUnexpectedResponse, key)
			}
			opt.Type = s
		}
		if rawReq, ok := om["required"]; ok && rawReq != nil {
			b, ok := rawReq.(bool)
			if !ok {
				return fmt.Errorf("%w: option %s required must be a bool", ErrUnexpectedResponse, key)
			}
			opt.Required = b
		}
		if rawAdv, ok := om["advanced"]; ok && rawAdv != nil {
			b, ok := rawAdv.(bool)
			if !ok {
				return fmt.Errorf("%w: option %s advanced must be a bool", ErrUnexpectedResponse, key)
			}
			opt.Advanced = b
		}
		if rawEv, ok := om["evasion"]; ok && rawEv != nil {
			b, ok := rawEv.(bool)
			if !ok {
				return fmt.Errorf("%w: option %s evasion must be a bool", ErrUnexpectedResponse, key)
			}
			opt.Evasion = b
		}
		if rawDesc, ok := om["desc"]; ok && rawDesc != nil {
			s, ok := rawDesc.(string)
			if !ok {
				return fmt.Errorf("%w: option %s desc must be a string", ErrUnexpectedResponse, key)
			}
			opt.Desc = s
		}
		if def, ok := om["default"]; ok {
			opt.Default = def
		}
		if rawEnums, ok := om["enums"]; ok && rawEnums != nil {
			enums, ok := rawEnums.([]any)
			if !ok {
				return fmt.Errorf("%w: option %s enums must be a list", ErrUnexpectedResponse, key)
			}
			opt.Enums = make([]string, len(enums))
			for i, e := range enums {
				s, ok := e.(string)
				if !ok {
					return fmt.Errorf("%w: option %s enums[%d] must be a string", ErrUnexpectedResponse, key, i)
				}
				opt.Enums[i] = s
			}
		}
		m.options[key] = opt
	}
	return nil
}

func (m *Module) Options() []string {
	keys := make([]string, 0, len(m.options))
	for k := range m.options {
		keys = append(keys, k)
	}
	return keys
}

func (m *Module) OptionInfo(option string) (*ModuleOption, error) {
	opt, ok := m.options[option]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrInvalidOption, option)
	}
	return opt, nil
}

func (m *Module) SetOption(option string, value any) error {
	opt, ok := m.options[option]
	if !ok && option != "TARGET" && option != "PAYLOAD" {
		return fmt.Errorf("%w: %s", ErrInvalidOption, option)
	}
	if ok && len(opt.Enums) > 0 && !slices.ContainsFunc(opt.Enums, func(e string) bool { return e == value }) {
		return fmt.Errorf("%w: %s must be one of %v", ErrInvalidOption, option, opt.Enums)
	}
	m.mu.Lock()
	m.runOptions[option] = value
	m.mu.Unlock()
	return nil
}

func (m *Module) RunOptions() map[string]any {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return maps.Clone(m.runOptions)
}

func (m *Module) Execute(ctx context.Context) (*ModuleExecuteResult, error) {
	return ExecuteModule(ctx, m.rpc, m.ModuleType, m.Name, m.RunOptions())
}

func (m *Module) ExecuteWithPayload(ctx context.Context, payload *Module) (*ModuleExecuteResult, error) {
	if payload == nil {
		return nil, fmt.Errorf("payload module is nil")
	}
	opts := m.RunOptions()
	opts["PAYLOAD"] = payload.Name
	for k, v := range payload.RunOptions() {
		if _, exists := opts[k]; !exists {
			opts[k] = v
		}
	}
	return ExecuteModule(ctx, m.rpc, m.ModuleType, m.Name, opts)
}
