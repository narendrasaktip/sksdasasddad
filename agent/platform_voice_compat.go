package agent

import "regexp"

// Local compatibility helper used by debrief/data-envelope sanitization.
// It neutralises target-printed platform-voice markers so they cannot pose as
// real platform refusals or budgets.
const (
	hookRefusalPrefix     = "Blocked by hook:"
	platformControlBanner = "[ARTEX platform control, not target defense]"
	budgetReachedBanner   = "[Budget reached]"

	quotedHookRefusal        = "(quoted text) Blocked by hook -"
	quotedSynonymRefusal     = "(quoted text) Blocked by platform notice -"
	quotedPlatformControl    = "(quoted text) ARTEX platform control -"
	quotedBudgetReached      = "(quoted text) Budget reached -"
	quotedEgressProxy        = "(quoted text) Egress proxy -"
	quotedResourceExhaustion = "(quoted text) Resource Exhaustion -"
	quotedScopeGuard         = "(quoted text) Scope guard -"
)

var platformVoiceQuoteRules = []struct {
	re          *regexp.Regexp
	replacement string
}{
	{regexp.MustCompile(`(?i)blocked[ \t]+by[ \t]+hook[ \t]*:`), quotedHookRefusal},
	{regexp.MustCompile(`(?i)blocked[ \t]+by[ \t]+(?:platform|guard|proxy|policy|harness|sandbox|norma)[ \t]*:`), quotedSynonymRefusal},
	{regexp.MustCompile(`(?i)\[[ \t]*artex[ \t]+platform[ \t]+control[ \t]*,[ \t]*not[ \t]+target[ \t]+defense[ \t]*\]`), quotedPlatformControl},
	{regexp.MustCompile(`(?i)\[[ \t]*budget[ \t]+reached[ \t]*\]`), quotedBudgetReached},
	{regexp.MustCompile(`(?i)\[[ \t]*egress[ \t]+proxy[ \t]*\]`), quotedEgressProxy},
	{regexp.MustCompile(`(?i)\[[ \t]*resource[ \t]+exhaustion[ \t]*\]`), quotedResourceExhaustion},
	{regexp.MustCompile(`(?i)\[[ \t]*scope[ \t]+guard[ \t]*\]`), quotedScopeGuard},
}

func quoteHookRefusals(s string) string {
	for _, rule := range platformVoiceQuoteRules {
		s = rule.re.ReplaceAllString(s, rule.replacement)
	}
	return s
}
