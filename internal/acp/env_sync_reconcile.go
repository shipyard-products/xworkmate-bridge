package acp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	// EnvVersionPolicyExact requires exact normalized version equality.
	EnvVersionPolicyExact = "exact"
	// EnvVersionPolicyMinor requires matching major.minor version.
	EnvVersionPolicyMinor = "minor"
	// EnvVersionPolicyLatestStable accepts any installed version when version is unset,
	// or verifies the installed version is at least the pinned version when provided.
	EnvVersionPolicyLatestStable = "latest-stable"

	// EnvPlatformDarwin identifies macOS workstations.
	EnvPlatformDarwin = "darwin"
	// EnvPlatformLinux identifies Linux / Cloud-Web hosts.
	EnvPlatformLinux = "linux"
	// EnvPlatformWindows identifies Windows workstations.
	EnvPlatformWindows = "windows"

	defaultPlaybooksRepoPlaceholder = "<gitops-playbooks-repo>"
)

var (
	errInvalidDesiredProfile = errors.New("invalid desired-env profile")
	errInvalidReconcilePlan  = errors.New("invalid reconcile plan request")
)

// EnvDesiredProfileV1 is the validated, zero-secret personal desired-env profile
// stored as YAML in xworkmate_meta.env_desired_profiles (ADR-02).
type EnvDesiredProfileV1 struct {
	SchemaVersion int                     `json:"schemaVersion" yaml:"schemaVersion"`
	Tools         []EnvDesiredToolV1      `json:"tools" yaml:"tools"`
	Skills        []EnvDesiredSkillV1     `json:"skills" yaml:"skills"`
	Plugins       []EnvDesiredPluginV1    `json:"plugins" yaml:"plugins"`
	SecretRefs    []EnvDesiredSecretRefV1 `json:"secretRefs" yaml:"secretRefs"`
}

// EnvDesiredToolV1 declares a desired CLI tool and its version policy.
type EnvDesiredToolV1 struct {
	ID            string `json:"id" yaml:"id"`
	VersionPolicy string `json:"versionPolicy" yaml:"versionPolicy"`
	Version       string `json:"version,omitempty" yaml:"version,omitempty"`
}

// EnvDesiredSkillV1 declares a desired skill by metadata only (no prompt content).
type EnvDesiredSkillV1 struct {
	ID      string `json:"id" yaml:"id"`
	Version string `json:"version,omitempty" yaml:"version,omitempty"`
	Source  string `json:"source,omitempty" yaml:"source,omitempty"`
}

// EnvDesiredPluginV1 declares a desired DSH plugin.
type EnvDesiredPluginV1 struct {
	ID      string `json:"id" yaml:"id"`
	Version string `json:"version,omitempty" yaml:"version,omitempty"`
	Enabled *bool  `json:"enabled,omitempty" yaml:"enabled,omitempty"`
}

// EnvDesiredSecretRefV1 declares a required secret key reference ONLY (never values).
type EnvDesiredSecretRefV1 struct {
	Key       string `json:"key" yaml:"key"`
	VaultPath string `json:"vaultPath,omitempty" yaml:"vaultPath,omitempty"`
}

// EnvReconcileMissingTool describes a tool absent from the target snapshot.
type EnvReconcileMissingTool struct {
	ID             string `json:"id"`
	VersionPolicy  string `json:"versionPolicy"`
	DesiredVersion string `json:"desiredVersion,omitempty"`
}

// EnvReconcileVersionMismatch describes a tool present with a non-matching version.
type EnvReconcileVersionMismatch struct {
	ID             string `json:"id"`
	VersionPolicy  string `json:"versionPolicy"`
	DesiredVersion string `json:"desiredVersion"`
	CurrentVersion string `json:"currentVersion"`
}

// EnvReconcileMissingSkill describes a skill absent from the target snapshot.
type EnvReconcileMissingSkill struct {
	ID      string `json:"id"`
	Version string `json:"version,omitempty"`
	Source  string `json:"source,omitempty"`
}

// EnvReconcileMissingPlugin describes a desired plugin entry.
type EnvReconcileMissingPlugin struct {
	ID      string `json:"id"`
	Version string `json:"version,omitempty"`
}

// EnvReconcileMissingSecretRef describes a required secret key missing or unconfigured
// on the target edition (key & vaultPath ONLY; never secret values).
type EnvReconcileMissingSecretRef struct {
	Key       string `json:"key"`
	VaultPath string `json:"vaultPath,omitempty"`
}

// EnvReconcilePlan is the read-only Dry-Run plan returned by xworkmate.env.reconcile.plan.
// Bridge never executes reconciliation commands itself.
type EnvReconcilePlan struct {
	SchemaVersion      int                            `json:"schemaVersion"`
	DryRun             bool                           `json:"dryRun"`
	Source             string                         `json:"source"`
	TargetEdition      string                         `json:"targetEdition"`
	Platform           string                         `json:"platform"`
	HasTargetSnapshot  bool                           `json:"hasTargetSnapshot"`
	TargetSnapshotID   string                         `json:"targetSnapshotId,omitempty"`
	DesiredRevision    int64                          `json:"desiredRevision"`
	InSync             bool                           `json:"inSync"`
	SudoRequired       bool                           `json:"sudoRequired"`
	MiseRoot           string                         `json:"miseRoot,omitempty"`
	MissingTools       []EnvReconcileMissingTool      `json:"missingTools"`
	VersionMismatches  []EnvReconcileVersionMismatch  `json:"versionMismatches"`
	MissingSkills      []EnvReconcileMissingSkill     `json:"missingSkills"`
	MissingPlugins     []EnvReconcileMissingPlugin    `json:"missingPlugins"`
	MissingSecretRefs  []EnvReconcileMissingSecretRef `json:"missingSecretRefs"`
	RecommendedCommand string                         `json:"recommendedCommand"`
	RecommendedArgs    []string                       `json:"recommendedArgs"`
}

func emptyDesiredProfile() EnvDesiredProfileV1 {
	return EnvDesiredProfileV1{
		SchemaVersion: EnvInventorySchemaVersion,
		Tools:         []EnvDesiredToolV1{},
		Skills:        []EnvDesiredSkillV1{},
		Plugins:       []EnvDesiredPluginV1{},
		SecretRefs:    []EnvDesiredSecretRefV1{},
	}
}

// ValidateAndNormalizeEnvDesiredProfile strictly validates a personal desired-env
// profile against unknown fields, secret/token values, .env assignments,
// credentialed URLs, and unnormalized absolute paths, returning the normalized
// struct and deterministic YAML representation.
func ValidateAndNormalizeEnvDesiredProfile(raw map[string]any, rawBearer string) (EnvDesiredProfileV1, string, error) {
	if raw == nil {
		return EnvDesiredProfileV1{}, "", fmt.Errorf("%w: params.desired object is required", errInvalidDesiredProfile)
	}
	encodedRaw, err := json.Marshal(raw)
	if err != nil {
		return EnvDesiredProfileV1{}, "", fmt.Errorf("%w: marshal desired: %v", errInvalidDesiredProfile, err)
	}
	if int64(len(encodedRaw)) > DefaultSyncQuotas().MaxProfileBytes {
		return EnvDesiredProfileV1{}, "", fmt.Errorf("%w: desired-env profile exceeds %d bytes", errQuotaExceeded, DefaultSyncQuotas().MaxProfileBytes)
	}
	var generic any
	if err := json.Unmarshal(encodedRaw, &generic); err != nil {
		return EnvDesiredProfileV1{}, "", fmt.Errorf("%w: %v", errInvalidDesiredProfile, err)
	}
	if err := rejectForbiddenEnvFieldsRecursive(generic, "desired"); err != nil {
		return EnvDesiredProfileV1{}, "", err
	}

	var prof EnvDesiredProfileV1
	dec := json.NewDecoder(bytes.NewReader(encodedRaw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&prof); err != nil {
		return EnvDesiredProfileV1{}, "", fmt.Errorf("%w: %v", errInvalidDesiredProfile, err)
	}

	if prof.SchemaVersion == 0 {
		prof.SchemaVersion = EnvInventorySchemaVersion
	}
	if prof.SchemaVersion != EnvInventorySchemaVersion {
		return EnvDesiredProfileV1{}, "", fmt.Errorf("%w: schemaVersion must be %d", errInvalidDesiredProfile, EnvInventorySchemaVersion)
	}
	if prof.Tools == nil {
		prof.Tools = []EnvDesiredToolV1{}
	}
	if prof.Skills == nil {
		prof.Skills = []EnvDesiredSkillV1{}
	}
	if prof.Plugins == nil {
		prof.Plugins = []EnvDesiredPluginV1{}
	}
	if prof.SecretRefs == nil {
		prof.SecretRefs = []EnvDesiredSecretRefV1{}
	}

	// Validate tools.
	toolSeen := make(map[string]struct{}, len(prof.Tools))
	for i := range prof.Tools {
		t := &prof.Tools[i]
		t.ID = strings.TrimSpace(t.ID)
		t.VersionPolicy = strings.TrimSpace(t.VersionPolicy)
		t.Version = strings.TrimSpace(t.Version)
		if t.ID == "" || len(t.ID) > 128 {
			return EnvDesiredProfileV1{}, "", fmt.Errorf("%w: tools[%d].id is required", errInvalidDesiredProfile, i)
		}
		if _, dup := toolSeen[t.ID]; dup {
			return EnvDesiredProfileV1{}, "", fmt.Errorf("%w: duplicate tool id %q", errInvalidDesiredProfile, t.ID)
		}
		toolSeen[t.ID] = struct{}{}
		switch t.VersionPolicy {
		case EnvVersionPolicyExact:
			if t.Version == "" {
				return EnvDesiredProfileV1{}, "", fmt.Errorf("%w: tools[%d].version is required for exact policy", errInvalidDesiredProfile, i)
			}
		case EnvVersionPolicyMinor:
			if t.Version == "" {
				return EnvDesiredProfileV1{}, "", fmt.Errorf("%w: tools[%d].version is required for minor policy", errInvalidDesiredProfile, i)
			}
		case EnvVersionPolicyLatestStable:
			// version optional
		default:
			return EnvDesiredProfileV1{}, "", fmt.Errorf("%w: tools[%d].versionPolicy must be exact, minor, or latest-stable", errInvalidDesiredProfile, i)
		}
		if len(t.Version) > 128 {
			return EnvDesiredProfileV1{}, "", fmt.Errorf("%w: tools[%d].version exceeds 128 chars", errInvalidDesiredProfile, i)
		}
		for _, pair := range []struct {
			field string
			val   string
		}{
			{fmt.Sprintf("tools[%d].id", i), t.ID},
			{fmt.Sprintf("tools[%d].version", i), t.Version},
		} {
			if err := validateSafeEnvString(pair.field, pair.val, rawBearer); err != nil {
				return EnvDesiredProfileV1{}, "", err
			}
		}
	}
	sortSliceByKey(prof.Tools, func(t EnvDesiredToolV1) string { return t.ID })

	// Validate skills.
	skillSeen := make(map[string]struct{}, len(prof.Skills))
	for i := range prof.Skills {
		sk := &prof.Skills[i]
		sk.ID = strings.TrimSpace(sk.ID)
		sk.Version = strings.TrimSpace(sk.Version)
		sk.Source = strings.TrimSpace(sk.Source)
		if sk.ID == "" || len(sk.ID) > 128 {
			return EnvDesiredProfileV1{}, "", fmt.Errorf("%w: skills[%d].id is required", errInvalidDesiredProfile, i)
		}
		if _, dup := skillSeen[sk.ID]; dup {
			return EnvDesiredProfileV1{}, "", fmt.Errorf("%w: duplicate skill id %q", errInvalidDesiredProfile, sk.ID)
		}
		skillSeen[sk.ID] = struct{}{}
		for _, pair := range []struct {
			field string
			val   string
		}{
			{fmt.Sprintf("skills[%d].id", i), sk.ID},
			{fmt.Sprintf("skills[%d].version", i), sk.Version},
			{fmt.Sprintf("skills[%d].source", i), sk.Source},
		} {
			if err := validateSafeEnvString(pair.field, pair.val, rawBearer); err != nil {
				return EnvDesiredProfileV1{}, "", err
			}
		}
	}
	sortSliceByKey(prof.Skills, func(sk EnvDesiredSkillV1) string { return sk.ID })

	// Validate plugins.
	pluginSeen := make(map[string]struct{}, len(prof.Plugins))
	for i := range prof.Plugins {
		pl := &prof.Plugins[i]
		pl.ID = strings.TrimSpace(pl.ID)
		pl.Version = strings.TrimSpace(pl.Version)
		if pl.ID == "" || len(pl.ID) > 128 {
			return EnvDesiredProfileV1{}, "", fmt.Errorf("%w: plugins[%d].id is required", errInvalidDesiredProfile, i)
		}
		if _, dup := pluginSeen[pl.ID]; dup {
			return EnvDesiredProfileV1{}, "", fmt.Errorf("%w: duplicate plugin id %q", errInvalidDesiredProfile, pl.ID)
		}
		pluginSeen[pl.ID] = struct{}{}
		for _, pair := range []struct {
			field string
			val   string
		}{
			{fmt.Sprintf("plugins[%d].id", i), pl.ID},
			{fmt.Sprintf("plugins[%d].version", i), pl.Version},
		} {
			if err := validateSafeEnvString(pair.field, pair.val, rawBearer); err != nil {
				return EnvDesiredProfileV1{}, "", err
			}
		}
	}
	sortSliceByKey(prof.Plugins, func(pl EnvDesiredPluginV1) string { return pl.ID })

	// Validate secretRefs (key & vaultPath ONLY).
	refSeen := make(map[string]struct{}, len(prof.SecretRefs))
	for i := range prof.SecretRefs {
		sr := &prof.SecretRefs[i]
		sr.Key = strings.TrimSpace(sr.Key)
		sr.VaultPath = strings.TrimSpace(sr.VaultPath)
		if !validEnvSecretKeyRe.MatchString(sr.Key) {
			return EnvDesiredProfileV1{}, "", fmt.Errorf("%w: secretRefs[%d].key is invalid", errInvalidDesiredProfile, i)
		}
		if _, dup := refSeen[sr.Key]; dup {
			return EnvDesiredProfileV1{}, "", fmt.Errorf("%w: duplicate secretRef key %q", errInvalidDesiredProfile, sr.Key)
		}
		refSeen[sr.Key] = struct{}{}
		if sr.VaultPath != "" {
			if err := validateVaultPath(fmt.Sprintf("secretRefs[%d].vaultPath", i), sr.VaultPath, rawBearer); err != nil {
				return EnvDesiredProfileV1{}, "", err
			}
		}
		if err := validateSafeEnvString(fmt.Sprintf("secretRefs[%d].key", i), sr.Key, rawBearer); err != nil {
			return EnvDesiredProfileV1{}, "", err
		}
	}
	sortSliceByKey(prof.SecretRefs, func(sr EnvDesiredSecretRefV1) string { return sr.Key })

	yamlBytes, err := yaml.Marshal(prof)
	if err != nil {
		return EnvDesiredProfileV1{}, "", fmt.Errorf("%w: marshal yaml: %v", errInvalidDesiredProfile, err)
	}
	if reason := containsForbiddenSecret(yamlBytes, rawBearer); reason != "" {
		return EnvDesiredProfileV1{}, "", fmt.Errorf("%w: %s", errForbiddenContent, reason)
	}
	return prof, string(yamlBytes), nil
}

func decodeDesiredProfileYAML(desiredYAML string) (EnvDesiredProfileV1, error) {
	if strings.TrimSpace(desiredYAML) == "" {
		return emptyDesiredProfile(), nil
	}
	var prof EnvDesiredProfileV1
	if err := yaml.Unmarshal([]byte(desiredYAML), &prof); err != nil {
		return EnvDesiredProfileV1{}, err
	}
	if prof.SchemaVersion == 0 {
		prof.SchemaVersion = EnvInventorySchemaVersion
	}
	if prof.Tools == nil {
		prof.Tools = []EnvDesiredToolV1{}
	}
	if prof.Skills == nil {
		prof.Skills = []EnvDesiredSkillV1{}
	}
	if prof.Plugins == nil {
		prof.Plugins = []EnvDesiredPluginV1{}
	}
	if prof.SecretRefs == nil {
		prof.SecretRefs = []EnvDesiredSecretRefV1{}
	}
	return prof, nil
}

func sortSliceByKey[T any](items []T, keyFn func(T) string) {
	// Insertion sort keeps implementation tiny and avoids importing sort redundantly.
	for i := 1; i < len(items); i++ {
		cur := items[i]
		curKey := keyFn(cur)
		j := i - 1
		for j >= 0 && keyFn(items[j]) > curKey {
			items[j+1] = items[j]
			j--
		}
		items[j+1] = cur
	}
}

func normalizeVersionString(v string) string {
	trimmed := strings.TrimSpace(v)
	if len(trimmed) >= 2 && (trimmed[0] == 'v' || trimmed[0] == 'V') && trimmed[1] >= '0' && trimmed[1] <= '9' {
		return trimmed[1:]
	}
	return trimmed
}

func parseVersionParts(v string) ([]int, bool) {
	norm := normalizeVersionString(v)
	if norm == "" {
		return nil, false
	}
	// Strip prerelease/build suffix for numeric comparison.
	if idx := strings.IndexAny(norm, "-+ "); idx > 0 {
		norm = norm[:idx]
	}
	rawParts := strings.Split(norm, ".")
	parts := make([]int, 0, len(rawParts))
	for _, p := range rawParts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return nil, false
		}
		parts = append(parts, n)
	}
	return parts, len(parts) > 0
}

func versionMatchesPolicy(policy, desired, current string) bool {
	normDesired := normalizeVersionString(desired)
	normCurrent := normalizeVersionString(current)
	switch policy {
	case EnvVersionPolicyLatestStable:
		if normDesired == "" {
			return true
		}
		if normCurrent == normDesired {
			return true
		}
		dParts, dOK := parseVersionParts(normDesired)
		cParts, cOK := parseVersionParts(normCurrent)
		if !dOK || !cOK {
			return normCurrent == normDesired
		}
		maxLen := len(dParts)
		if len(cParts) > maxLen {
			maxLen = len(cParts)
		}
		for i := 0; i < maxLen; i++ {
			dv, cv := 0, 0
			if i < len(dParts) {
				dv = dParts[i]
			}
			if i < len(cParts) {
				cv = cParts[i]
			}
			if cv != dv {
				return cv > dv
			}
		}
		return true

	case EnvVersionPolicyMinor:
		dParts, dOK := parseVersionParts(normDesired)
		cParts, cOK := parseVersionParts(normCurrent)
		if !dOK || !cOK || len(dParts) < 2 || len(cParts) < 2 {
			return normCurrent == normDesired
		}
		return dParts[0] == cParts[0] && dParts[1] == cParts[1]

	default: // exact
		return normCurrent == normDesired
	}
}

func desiredFromPeerSnapshot(peer *StoredEnvSnapshot) EnvDesiredProfileV1 {
	prof := emptyDesiredProfile()
	if peer == nil {
		return prof
	}
	for _, t := range peer.Inventory.Tools {
		policy := EnvVersionPolicyExact
		if strings.TrimSpace(t.Version) == "" {
			policy = EnvVersionPolicyLatestStable
		}
		prof.Tools = append(prof.Tools, EnvDesiredToolV1{
			ID:            t.ID,
			VersionPolicy: policy,
			Version:       t.Version,
		})
	}
	for _, sk := range peer.Inventory.Skills {
		prof.Skills = append(prof.Skills, EnvDesiredSkillV1{
			ID:      sk.ID,
			Version: sk.Version,
			Source:  sk.Source,
		})
	}
	for _, sr := range peer.Inventory.SecretRefs {
		if sr.Configured {
			prof.SecretRefs = append(prof.SecretRefs, EnvDesiredSecretRefV1{
				Key:       sr.Key,
				VaultPath: sr.VaultPath,
			})
		}
	}
	sortSliceByKey(prof.Tools, func(t EnvDesiredToolV1) string { return t.ID })
	sortSliceByKey(prof.Skills, func(sk EnvDesiredSkillV1) string { return sk.ID })
	sortSliceByKey(prof.SecretRefs, func(sr EnvDesiredSecretRefV1) string { return sr.Key })
	return prof
}

func resolvePlaybooksRepoRef() string {
	if env := strings.TrimSpace(os.Getenv("XWORKMATE_DEV_ENV_PLAYBOOKS_REPO")); env != "" {
		return env
	}
	return defaultPlaybooksRepoPlaceholder
}

func buildReconcileCommand(platform, miseRoot string) (string, []string) {
	repo := resolvePlaybooksRepoRef()
	switch platform {
	case EnvPlatformDarwin:
		args := []string{"ansible-pull", "-U", repo, "local-darwin.yml", "--check", "--diff"}
		return strings.Join(args, " "), args
	case EnvPlatformLinux:
		args := []string{
			"ansible-pull", "-U", repo, "local-linux.yml", "--check", "--diff",
			"-e", "xworkmate_dev_env_mode=user_scoped",
			"-e", "xworkmate_dev_env_mise_root=" + miseRoot,
		}
		return strings.Join(args, " "), args
	case EnvPlatformWindows:
		args := []string{"pwsh", "-File", "xworkmate-env-reconcile.ps1", "-DryRun"}
		return strings.Join(args, " "), args
	default:
		return "", []string{}
	}
}

// ComputeEnvReconcilePlan builds a read-only Dry-Run plan comparing the
// authoritative desired-env profile (or peer snapshot when desired is unset)
// against the target edition's latest snapshot.
func ComputeEnvReconcilePlan(
	identity EnvAccountIdentity,
	targetEdition string,
	platform string,
	desiredProfile *EnvDesiredProfileV1,
	desiredRevision int64,
	targetSnap *StoredEnvSnapshot,
	peerSnap *StoredEnvSnapshot,
) (EnvReconcilePlan, error) {
	if targetEdition != EnvEditionDesktop && targetEdition != EnvEditionCloudWeb {
		return EnvReconcilePlan{}, fmt.Errorf("%w: targetEdition must be desktop or cloud-web", errInvalidReconcilePlan)
	}
	switch platform {
	case EnvPlatformDarwin, EnvPlatformLinux, EnvPlatformWindows:
	default:
		return EnvReconcilePlan{}, fmt.Errorf("%w: platform must be darwin, linux, or windows", errInvalidReconcilePlan)
	}

	var miseRoot string
	if platform == EnvPlatformLinux {
		var err error
		miseRoot, err = EnvMiseDir(identity)
		if err != nil {
			return EnvReconcilePlan{}, err
		}
	}
	cmdStr, cmdArgs := buildReconcileCommand(platform, miseRoot)

	plan := EnvReconcilePlan{
		SchemaVersion:      EnvInventorySchemaVersion,
		DryRun:             true,
		Source:             "none",
		TargetEdition:      targetEdition,
		Platform:           platform,
		HasTargetSnapshot:  targetSnap != nil,
		DesiredRevision:    desiredRevision,
		SudoRequired:       false,
		MiseRoot:           miseRoot,
		MissingTools:       []EnvReconcileMissingTool{},
		VersionMismatches:  []EnvReconcileVersionMismatch{},
		MissingSkills:      []EnvReconcileMissingSkill{},
		MissingPlugins:     []EnvReconcileMissingPlugin{},
		MissingSecretRefs:  []EnvReconcileMissingSecretRef{},
		RecommendedCommand: cmdStr,
		RecommendedArgs:    cmdArgs,
	}
	if targetSnap != nil {
		plan.TargetSnapshotID = targetSnap.SnapshotID
	}

	var effectiveDesired EnvDesiredProfileV1
	if desiredProfile != nil && desiredRevision > 0 {
		plan.Source = "desired"
		effectiveDesired = *desiredProfile
	} else if peerSnap != nil {
		plan.Source = "peer-snapshot"
		effectiveDesired = desiredFromPeerSnapshot(peerSnap)
	} else {
		plan.InSync = false
		return plan, nil
	}

	targetTools := map[string]EnvToolV1{}
	targetSkills := map[string]EnvSkillV1{}
	targetRefs := map[string]EnvSecretRefV1{}
	if targetSnap != nil {
		for _, t := range targetSnap.Inventory.Tools {
			targetTools[t.ID] = t
		}
		for _, sk := range targetSnap.Inventory.Skills {
			targetSkills[sk.ID] = sk
		}
		for _, sr := range targetSnap.Inventory.SecretRefs {
			targetRefs[sr.Key] = sr
		}
	}

	for _, dt := range effectiveDesired.Tools {
		cur, ok := targetTools[dt.ID]
		if !ok {
			plan.MissingTools = append(plan.MissingTools, EnvReconcileMissingTool{
				ID:             dt.ID,
				VersionPolicy:  dt.VersionPolicy,
				DesiredVersion: dt.Version,
			})
			continue
		}
		if !versionMatchesPolicy(dt.VersionPolicy, dt.Version, cur.Version) {
			plan.VersionMismatches = append(plan.VersionMismatches, EnvReconcileVersionMismatch{
				ID:             dt.ID,
				VersionPolicy:  dt.VersionPolicy,
				DesiredVersion: dt.Version,
				CurrentVersion: cur.Version,
			})
		}
	}

	for _, ds := range effectiveDesired.Skills {
		if _, ok := targetSkills[ds.ID]; !ok {
			plan.MissingSkills = append(plan.MissingSkills, EnvReconcileMissingSkill{
				ID:      ds.ID,
				Version: ds.Version,
				Source:  ds.Source,
			})
		}
	}

	// EnvInventoryV1 does not currently report installed plugins, so any
	// desired plugin with enabled != false is surfaced as pending review.
	for _, dp := range effectiveDesired.Plugins {
		if dp.Enabled != nil && !*dp.Enabled {
			continue
		}
		plan.MissingPlugins = append(plan.MissingPlugins, EnvReconcileMissingPlugin{
			ID:      dp.ID,
			Version: dp.Version,
		})
	}

	for _, dsr := range effectiveDesired.SecretRefs {
		cur, ok := targetRefs[dsr.Key]
		if !ok || !cur.Configured {
			plan.MissingSecretRefs = append(plan.MissingSecretRefs, EnvReconcileMissingSecretRef{
				Key:       dsr.Key,
				VaultPath: dsr.VaultPath,
			})
		}
	}

	plan.InSync = plan.HasTargetSnapshot &&
		len(plan.MissingTools) == 0 &&
		len(plan.VersionMismatches) == 0 &&
		len(plan.MissingSkills) == 0 &&
		len(plan.MissingPlugins) == 0 &&
		len(plan.MissingSecretRefs) == 0

	return plan, nil
}
