package collector

import (
	yara_x "github.com/VirusTotal/yara-x/go"
)

// Validate compiles a single rule with YARA-X, returning the compile error
// if the rule is not accepted by the (strict) YARA-X compiler.
func Validate(ruleText string) error {
	_, err := yara_x.Compile(ruleText)
	return err
}
