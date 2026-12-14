// Package cli is the command-line interface, used when the binary is invoked
// with arguments. Without arguments, main.go launches the GUI instead.
package cli

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/devsec-audit/devsec-audit/internal/config"
	"github.com/devsec-audit/devsec-audit/internal/extract"
	"github.com/devsec-audit/devsec-audit/internal/report"
	"github.com/devsec-audit/devsec-audit/internal/task"
	"github.com/spf13/cobra"
)

var rootCmd = &cobra.Command{
	Use:   "devsec-audit",
	Short: "Audit your dev machine for known CVEs",
}

var (
	cfgPath   string
	output    string
	sarifPath string
)

func init() {
	scanCmd := &cobra.Command{
		Use:   "scan",
		Short: "Scan the machine and report known vulnerabilities",
		RunE:  runScan,
	}
	scanCmd.Flags().StringVarP(&cfgPath, "config", "c", "", "config file (default: $"+config.EnvVar+", ./"+config.FileName+", user config dir, or built-in defaults)")
	scanCmd.Flags().StringVarP(&output, "output", "o", "table", "output format: table|json")
	scanCmd.Flags().StringVar(&sarifPath, "sarif", "", "also write a SARIF report to this file")
	rootCmd.AddCommand(scanCmd)

	rootCmd.AddCommand(&cobra.Command{
		Use:   "ecosystems",
		Short: "List the supported ecosystems",
		Run: func(cmd *cobra.Command, _ []string) {
			for _, e := range extract.All() {
				fmt.Println(e)
			}
		},
	})
}

// Execute runs the CLI.
func Execute() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func runScan(cmd *cobra.Command, _ []string) error {
	_, cfg, err := config.Resolve(cfgPath)
	if err != nil {
		return err
	}

	rep, err := task.NewRunner(cfg).Run(cmd.Context())
	if err != nil {
		return err
	}

	if sarifPath != "" {
		if err := report.WriteSARIF(rep, sarifPath); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "SARIF written to %s\n", sarifPath)
	}

	switch output {
	case "json":
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	default:
		printTable(rep)
	}
	return nil
}

func printTable(rep *report.Report) {
	fmt.Print(report.Text(rep))
}
