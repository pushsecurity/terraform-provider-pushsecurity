package controlspec

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ValueKind says how the API and the browser extension treat the values of a
// criterion's matches, for the criteria where that differs from "any string".
type ValueKind int

const (
	// PlainValues have no checks beyond the schema's.
	PlainValues ValueKind = iota

	// LowercaseValues are lowercased by the API on write: file download
	// blocking's file names, which the extension then matches as a
	// case-insensitive substring.
	LowercaseValues

	// FileExtensionValues are lowercased by the API on write and must be a dot
	// followed by one or two labels of letters, digits and hyphens, such as
	// `.exe` or `.tar.gz`.
	FileExtensionValues

	// DomainValues are plain domains, lowercased by the API on write: account
	// condition enforcement's login domains, which the extension compares
	// with the domain of the login email.
	DomainValues

	// The three kinds below are checked in urlpatterns.go and
	// filenamepatterns.go; the comment at the top of each says why.

	// MatchPatternURLs are `*://` URL patterns evaluated as WebExtension match
	// patterns. File download and upload blocking.
	MatchPatternURLs

	// GlobURLs are `*://` URL patterns matched as a regular expression in
	// which `*` is `.*`, `.` matches only itself, and every other character
	// keeps its regular expression meaning. Clipboard blocking and the URL
	// pattern app banner.
	GlobURLs

	// FileNameRegexes are regular expressions matched as JavaScript `RegExp`
	// patterns, which the API validates by different rules. File download and
	// upload blocking.
	FileNameRegexes

	// DomainPatterns are an exact domain such as `example.com`, or one with a
	// leading wildcard label such as `*.example.com`, of at most 75
	// characters: domain category blocking's ignored domains, in the rules
	// and the control-wide list alike. The API stores them as written.
	DomainPatterns

	// DomainCategoryIDs are AlphaMountain category identifiers, written as a
	// canonical decimal number. The API refuses any other form, and accepts
	// any number in that form, including one no category has.
	DomainCategoryIDs
)

// ValueProblem is what is wrong with one criterion value.
type ValueProblem struct {
	// Warning marks a value that works, but not the way it reads.
	Warning bool
	// Summary is a one-line statement of the problem.
	Summary string
	// Detail explains what happens to the value and what to write instead.
	Detail string
}

// CheckValue returns what is wrong with one value of the criterion's matches,
// or nil when nothing is.
//
// A value the schema accepts can still fail in three ways, and only the first
// is visible without this:
//
//   - The API rejects it, and the apply fails with a 400.
//   - The API rewrites it before storing it. The provider sets state from what
//     the API stored, so the apply fails with "Provider produced inconsistent
//     result after apply".
//   - The API stores it, but it can never match. Nothing fails: the rule
//     just never matches.
//
// There is no dry-run endpoint, so plan is the only place to catch any of
// them before the pull request merges.
func (c Criterion) CheckValue(v string) *ValueProblem { return c.Values.Check(v) }

// CheckValue returns what is wrong with one value of a TypeStringSet field, by
// the same rules as Criterion.CheckValue.
func (f Field) CheckValue(v string) *ValueProblem { return f.Values.Check(v) }

// CheckValue returns what is wrong with one entry of a GlobalStringList, by
// the same rules as Criterion.CheckValue.
func (g Global) CheckValue(v string) *ValueProblem { return g.Values.Check(v) }

// Check returns what is wrong with one value of this kind, or nil when
// nothing is.
func (k ValueKind) Check(v string) *ValueProblem {
	switch k {
	case LowercaseValues:
		return checkLowercase(v, "file names")
	case FileExtensionValues:
		return checkFileExtension(v)
	case DomainValues:
		return checkDomain(v)
	case MatchPatternURLs, GlobURLs:
		return checkURLPattern(v, k)
	case FileNameRegexes:
		return checkFileNameRegex(v)
	case DomainPatterns:
		return checkDomainPattern(v)
	case DomainCategoryIDs:
		return checkDomainCategoryID(v)
	}
	return nil
}

// checkLowercase catches a value the API will lowercase on write, which would
// come back different from what was planned.
func checkLowercase(v, what string) *ValueProblem {
	if lower := strings.ToLower(v); lower != v {
		return &ValueProblem{
			Summary: "Value must be lowercase",
			Detail: fmt.Sprintf("The Push API stores %s in lowercase and matches them ignoring "+
				"case, so %q would be stored as %q and the apply would report an "+
				"inconsistent result. Write %q.", what, v, lower, lower),
		}
	}
	return nil
}

// fileExtensionRegex is the file extension format the API accepts.
var fileExtensionRegex = regexp.MustCompile(`^\.[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)?$`)

func checkFileExtension(v string) *ValueProblem {
	if !fileExtensionRegex.MatchString(v) {
		return &ValueProblem{
			Summary: "Not a file extension the Push API accepts",
			Detail: fmt.Sprintf("%q is not a file extension the Push API accepts: write a dot "+
				"followed by letters, digits or hyphens, such as `.exe`, with at most one "+
				"more dot, such as `.tar.gz`.", v),
		}
	}
	return checkLowercase(v, "file extensions")
}

// maxDomainLength is the longest domain the API accepts.
const maxDomainLength = 253

// checkDomain applies the API's deliberately loose domain check: at most 253
// characters, at least one dot, and no whitespace, `@` or `*`.
func checkDomain(v string) *ValueProblem {
	if utf8.RuneCountInString(v) > maxDomainLength || !strings.Contains(v, ".") ||
		strings.ContainsAny(v, "@*") || strings.IndexFunc(v, unicode.IsSpace) >= 0 {
		return &ValueProblem{
			Summary: "Not a domain the Push API accepts",
			Detail: fmt.Sprintf("%q is not a domain the Push API accepts: write a domain such as "+
				"`example.com`, with at least one dot, no wildcard, `@` or whitespace, and at most "+
				"%d characters.", v, maxDomainLength),
		}
	}
	return checkLowercase(v, "login domains")
}

// maxDomainPatternLength is the longest domain pattern the API accepts.
const maxDomainPatternLength = 75

// domainPatternRegex is the API's own pattern for an ignored domain, which it
// applies ignoring case.
var domainPatternRegex = regexp.MustCompile(`(?i)^(?:\*\.)?(?:[a-z0-9-]{1,63}\.)+[a-z]{2,63}$`)

func checkDomainPattern(v string) *ValueProblem {
	if utf8.RuneCountInString(v) > maxDomainPatternLength || !domainPatternRegex.MatchString(v) {
		return &ValueProblem{
			Summary: "Not a domain pattern the Push API accepts",
			Detail: fmt.Sprintf("%q is not a domain pattern the Push API accepts: write an exact "+
				"domain such as `example.com`, or a wildcard such as `*.example.com` to cover its "+
				"subdomains, in at most %d characters. A wildcard can only stand for a whole "+
				"leading label.", v, maxDomainPatternLength),
		}
	}
	return nil
}

// maxDomainCategoryID is the highest AlphaMountain category identifier the
// Push API documents. The categories are numbered from 0 with no gaps.
const maxDomainCategoryID = 88

func checkDomainCategoryID(v string) *ValueProblem {
	canonical := v != "" && strings.Trim(v, "0123456789") == "" && (v == "0" || v[0] != '0')
	if !canonical {
		return &ValueProblem{
			Summary: "Not a domain category identifier",
			Detail: fmt.Sprintf("%q is not a domain category identifier the Push API accepts: "+
				"write the category's number with no sign, spaces or leading zeros, such as `24`.", v),
		}
	}
	if n, err := strconv.Atoi(v); err != nil || n > maxDomainCategoryID {
		return &ValueProblem{
			Warning: true,
			Summary: "Not a domain category this provider knows",
			Detail: fmt.Sprintf("The Push API accepts any category number, but the categories it "+
				"documents run from 0 to %d, so a rule matching %q matches nothing unless Push "+
				"has added that category since this version of the provider was released.",
				maxDomainCategoryID, v),
		}
	}
	return nil
}

// DuplicatesIgnoringCase groups the values that are the same when case is
// ignored, each group sorted and holding at least two, in the order the first
// of each group sorts.
func DuplicatesIgnoringCase(vals []string) [][]string {
	groups := map[string][]string{}
	for _, v := range vals {
		k := strings.ToLower(v)
		groups[k] = append(groups[k], v)
	}
	var out [][]string
	for _, g := range groups {
		if len(g) > 1 {
			slices.Sort(g)
			out = append(out, g)
		}
	}
	slices.SortFunc(out, func(a, b []string) int { return strings.Compare(a[0], b[0]) })
	return out
}
