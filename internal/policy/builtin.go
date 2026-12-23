package policy

import (
	"regexp"
	"slices"
)

// builtInRule is a rule with several patterns, of which one must match. The patterns are
// for lower-case text. Most of them start with fixed text, because package regexp skips to
// that text quickly. Otherwise, a large body could take seconds to search.
type builtInRule struct {
	id       string
	score    int
	patterns []string
}

func (r builtInRule) compile() rule {
	patterns := make([]*regexp.Regexp, len(r.patterns))
	for i, pattern := range r.patterns {
		patterns[i] = regexp.MustCompile("(?s)" + pattern)
	}
	return rule{id: r.id, score: r.score, patterns: patterns, isBuiltIn: true}
}

// Parts of the patterns below.
const (
	// valueEnd matches what follows a value in a query, a form, or JSON, or closes a command.
	valueEnd = "(?:$|[\\s&\"'`;|)<,}\\\\])"
	// fieldEnd matches what follows a field in a query, a form, JSON, or a multipart form.
	fieldEnd = `(?:$|[&"]|\r?\n--)`
	// fieldText matches text in a field, but not the bytes of a binary file.
	fieldText = `[^\x00-\x1f\x{fffd}'"&=]*`
	// closedValue matches a value and the quotation mark with which an attacker closes it. It
	// includes the value, because "'--" alone is common in binary files.
	closedValue = fieldText + `'[ \t);]*`

	// sqlGap matches what a database accepts between words: spaces, comments, parentheses,
	// and control characters. MySQL can read the byte A0 as a space, and matching replaces
	// that byte. A plus sign is no part of it, because decoding makes it a space.
	sqlGap      = `(?:[\x01-\x20\x{fffd}(]|/\*!\d*|/\*.*?\*/|\*/|--[^\n]*\n|#[^\n]*\n)`
	sqlLiteral  = `(?:[-+~]*(?:0x[0-9a-f]+|\d[\d.]*)|'[^']*'|"[^"]*"|\b(?:true|false|null)\b)`
	sqlOperator = sqlGap + `*(?:[=<>]+|!=|\b(?:like|rlike|regexp)\b)` + sqlGap + `*`
	sqlOr       = `[\s)]*` + sqlGap + `*(?:\b(?:or|and|xor)\b|\|\||&&)` + sqlGap + `*`

	// sqlCondition matches a condition that an attacker adds after a string or a number.
	sqlCondition = sqlOr + `(?:not` + sqlGap + `+)?(?:` +
		sqlLiteral + `[\s)]*` + sqlOperator + `(?:` + sqlLiteral + `|['"]|select\b|\w+\()` +
		`|` + sqlLiteral + `[\s)]*(?:(?:--\s*[-+\w]{0,8}|#)(?:;|` + fieldEnd + `)|/\*|\bis\s+(?:not\s+)?null\b|\bin` + sqlGap + `*select\b)` +
		`|(?:select|exists)\b` +
		`|(?:ascii|benchmark|char_length|concat|database|extractvalue|hex|if|left|length|mid|ord|right|sleep|substr` +
		`|substring|updatexml|user|version)\(` +
		`)`
	// sqlStringCondition matches more, because fewer ordinary texts have a single quotation
	// mark before such a condition.
	sqlStringCondition = sqlOr + `(?:[\w.]+` + sqlOperator + `['\d]|'` + fieldText + `(?:;|` + fieldEnd + `))`

	// scriptCode matches the colon and the code after "javascript" or "vbscript", but not a
	// title or a link in prose.
	scriptCode = `\s*:(?://[^\n]*\n)?(?:\S*[(` + "`" + `=]|\s+[\w.]*[(` + "`" + `])`

	// addedEventHandler matches what an attacker writes after the quotation mark that closes
	// an attribute. It has the usual names only, because "on" starts other words too.
	addedEventHandler = `(?:[^"'<>&]*[\s/])?on(?:animation|auxclick|before|begin|blur|change|click|contextmenu|copy|cut` +
		`|dblclick|drag|drop|end|error|focus|hashchange|input|invalid|key|load|message|mouse|page|paste|play|pointer` +
		`|reset|resize|scroll|search|select|show|start|submit|toggle|touch|transition|unload|wheel)[a-z]*\s*=`

	shellPath = `[ \t]*(?:/[\w./-]*/)?` // Such as "/bin/".
	// shellGap matches what a shell accepts between words.
	shellGap = `(?:[ \t]+|\$\{?ifs\}?)`
	// shellArgument matches the start of an argument that is unlikely after a word in prose.
	shellArgument = `(?:` + shellGap + `(?:--?\w|~?/|\.\.?/|\w+://|\$[a-z{(])` +
		`|[ \t]*>\s*[/~.][\w./]` +
		// This isn't the start of a closing tag, such as "</p>".
		`|[ \t]*<\s*(?:[~.]|/[\w.-]+(?:/|` + valueEnd + `)))`
	shellFile = shellGap + `(?:(?:[\w-]+\.)+[a-z][\w-]*|\d+(?:\.\d+){3})(?:[/:]|` + valueEnd + `)`
)

// Commands are in alphabetical order, which lets package regexp share their beginnings.
const (
	// shellWord matches commands that are also common words, names of products, or names of
	// fields.
	shellWord = `(?:dir|echo|env|find|head|hostname|id|kill|less|ls|more|node|php|ps|pwd|python[\d.]*|ruby|tail|tee|touch)`
	// shellWordAlone matches those that tell an attacker something without an argument.
	shellWordAlone = `(?:dir|env|hostname|id|ls|ps|pwd)`
	// shellCommand matches commands that mostly aren't.
	shellCommand = `(?:awk|bash|cat|chmod|chown|cmd(?:\.exe)?|cp|curl|dash|dig|grep|ifconfig|ipconfig|ksh|mv|nc|ncat` +
		`|netcat|netstat|nslookup|perl|ping|powershell|printenv|rm|sed|sh|socat|ssh|tac|telnet|uname|wget|whoami|xargs|zsh)`
	shellCommandWithArgument = shellPath + `(?:` + shellWord + shellArgument +
		`|` + shellCommand + `(?:` + shellArgument + `|` + shellFile + `)` +
		`|ps\s+(?:aux|ef)\b` +
		`|sleep\s+\d+\s*(?:[;|)#'` + "`" + `]|` + fieldEnd + `))`
	// shellWordAfterValue matches a value and a command that an attacker adds to it. In a
	// cookie, another one can follow.
	shellWordAfterValue = `[^;&"\n]*(?:(?:;|\||&&)\s*` + shellWordAlone + fieldEnd +
		`|(?:\||&&)\s*` + shellWordAlone + `;)`
	shellCommandAlone = shellPath + `(?:ifconfig|ipconfig|netstat|printenv|uname|whoami)` + valueEnd
)

// fieldStarts match what precedes a field: in a query or a form, in JSON, at the start of
// the text, and in a multipart form.
var fieldStarts = []string{`=`, `"`, `^`, `\n\r?\n`}

// builtInRules find common attacks. A rule has a score below the default threshold if
// ordinary requests are likely to match it too.
var builtInRules = []builtInRule{
	{"sql-union-select", 5, []string{
		`union` + sqlGap + `+(?:(?:all|distinct)` + sqlGap + `+)?select\b`,
	}},
	{"sql-condition", 5, []string{
		`'` + sqlCondition, `"` + sqlCondition, `\d` + sqlCondition, `'` + sqlStringCondition,
	}},
	{"sql-comment-after-quote", 5, withPrefixes(append([]string{`/`}, fieldStarts...),
		closedValue+`(?:(?:--`+fieldText+`|#\s*)(?:;|`+fieldEnd+`)|/\*)`)},
	{"sql-statement", 5, []string{
		`;` + sqlGap + `*(?:` +
			`(?:drop|alter|truncate|create)` + sqlGap + `+(?:table|database|schema|procedure)` + sqlGap + `+[\w"'.\[` + "`" + `]` +
			`|insert` + sqlGap + `+into\b` +
			`|delete` + sqlGap + `+from\b` +
			`|update` + sqlGap + `+[\w.]+` + sqlGap + `+set\b` +
			`|exec(?:ute)?` + sqlGap + `+(?:master|xp_|sp_))`,
	}},
	{"sql-delay", 5, []string{`waitfor` + sqlGap + `+delay\b`, `pg_sleep\s*\(`, `benchmark\s*\(\s*\d`}},
	{"sql-subquery", 3, []string{`\(` + sqlGap + `*select\b.+\bfrom\b`}},
	{"sql-system-table", 3, []string{
		`information_schema\b`, `pg_catalog\b`, `sqlite_(?:master|schema)\b`, `sys\.(?:tables|objects|databases)\b`,
	}},
	{"xss-script-tag", 5, []string{`<script(?:$|[^\w-])`}},
	{"xss-event-handler", 5, []string{
		`<[a-z!/?].*[\s/"'` + "`" + `]on[a-z]{3,}\s*=`,
		// An attribute that an attacker adds to a tag of the application.
		`"` + addedEventHandler,
		`'` + addedEventHandler,
	}},
	// Browsers ignore line breaks in the scheme.
	{"xss-javascript-url", 5, []string{
		`j\s*a\s*v\s*a\s*s\s*c\s*r\s*i\s*p\s*t` + scriptCode,
		`v\s*b\s*s\s*c\s*r\s*i\s*p\s*t` + scriptCode,
	}},
	{"xss-active-element", 5, []string{
		`<(?:applet|embed|iframe|object)(?:$|[^\w-])`,
		`<(?:base|link|meta)[\s/]+[a-z]`,
	}},
	{"path-traversal", 5, []string{
		`(?:^|[\s=:,/\\"'(])\.\.;?[\\/](?:$|[\w.%~$&"'#?;/\\])`,
		`/\.\.;?(?:$|[\s&"'#?])`,
		`\\\.\.(?:$|[\s&"'#?])`,
		`\.\.\.\.+[\\/]`,
	}},
	{"system-file", 5, []string{
		`/etc/[./]*(?:passwd|shadow|sudoers|group)\b`,
		`/proc/(?:self|\d+)/`,
		`win\.ini\b`,
		`boot\.ini\b`,
		`/\.(?:env|git|svn|ssh|aws|htpasswd|htaccess)(?:$|[^\w-])`,
	}},
	{"command-with-argument", 5, withPrefixes([]string{`;`, `\|`, `&`, "`", `\n`, `\$\(`}, shellCommandWithArgument)},
	{"command-alone", 5, slices.Concat(
		withPrefixes([]string{`;`, `\|`, `&`, "`", `\$\(`}, shellCommandAlone),
		[]string{`\$\(\s*` + shellWordAlone + `\s*\)`},
		withPrefixes(fieldStarts, shellWordAfterValue),
	)},
	// The start of an attack on old versions of Bash, known as Shellshock.
	{"shell-function", 5, []string{`\(\)\s*\{\s*:\s*;`}},
}

func withPrefixes(prefixes []string, pattern string) []string {
	patterns := slices.Clone(prefixes)
	for i := range patterns {
		patterns[i] += pattern
	}
	return patterns
}
