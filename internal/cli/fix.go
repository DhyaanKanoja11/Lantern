package cli

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"

	"github.com/DhyaanKanoja11/Lantern/internal/domain"
	"github.com/DhyaanKanoja11/Lantern/internal/exposure"
	"github.com/DhyaanKanoja11/Lantern/internal/remediation"
	"github.com/spf13/cobra"
)

var (
	dryRunFlag    bool
	diffFlag      bool
	yesFlag       bool
	rollbackFlag  string
	fixAnalyzer   exposure.Analyzer      = exposure.NewDefaultAnalyzer()
	fixRemediator remediation.Remediator = remediation.NewDefaultRemediator()
	fixOS                                = func() string { return runtime.GOOS }
	fixEUID                              = func() int { return os.Geteuid() }
)

var fixCmd = &cobra.Command{
	Use:   "fix <port>",
	Short: "Apply automated remediation to a supported exposure",
	Args:  cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		if rollbackFlag != "" {
			prev, err := exposure.RollbackIntentRemediation(rollbackFlag, "", false)
			if err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), "Lantern Rollback")
			fmt.Fprintf(cmd.OutOrStdout(), "Backup: %s\nTarget: %s\n\n", prev.BackupPath, prev.TargetPath)
			if dryRunFlag {
				fmt.Fprintln(cmd.OutOrStdout(), "Dry-run mode: no changes will be made.")
				return nil
			}
			approved := yesFlag
			if !approved {
				fmt.Fprint(cmd.OutOrStdout(), "Restore backup? [y/N]: ")
				reader := bufio.NewReader(cmd.InOrStdin())
				answer, _ := reader.ReadString('\n')
				answer = strings.TrimSpace(answer)
				approved = strings.EqualFold(answer, "y") || strings.EqualFold(answer, "yes")
			}
			if !approved {
				fmt.Fprintln(cmd.OutOrStdout(), "Rollback cancelled. No changes made.")
				return nil
			}
			res, err := exposure.RollbackIntentRemediation(rollbackFlag, "", true)
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Rollback applied (verified=%v): %s\n", res.RestoredVerified, res.TargetPath)
			return nil
		}
		if len(args) != 1 {
			return fmt.Errorf("accepts 1 arg(s), received %d", len(args))
		}
		portVal, err := strconv.ParseUint(args[0], 10, 32)
		if err != nil {
			return fmt.Errorf("invalid port number %q: must be an integer between 1 and 65535", args[0])
		}
		if portVal == 0 || portVal > 65535 {
			return fmt.Errorf("invalid port number %d: port must be between 1 and 65535", portVal)
		}

		analyzer := fixAnalyzer
		exp, err := analyzer.Why(cmd.Context(), uint16(portVal), ".")
		if err != nil {
			if errors.Is(err, exposure.ErrNoListener) {
				if diffFlag {
					return fmt.Errorf("no listening service found on port %d", portVal)
				}
				fmt.Fprintf(cmd.OutOrStdout(), "No listening service found on port %d.\n", portVal)
				return nil
			}
			return err
		}

		remediator := fixRemediator
		plan, err := remediator.Plan(cmd.Context(), exp)
		if err != nil {
			return err
		}

		if diffFlag {
			diffStr, err := remediator.Diff(cmd.Context(), plan)
			if err != nil {
				return err
			}
			fmt.Fprint(cmd.OutOrStdout(), diffStr)
			return nil
		}

		switch plan.Status {
		case domain.RemediationUnsupported:
			fmt.Fprintln(cmd.OutOrStdout(), "Lantern Fix")
			fmt.Fprintln(cmd.OutOrStdout())
			fmt.Fprintf(cmd.OutOrStdout(), "Port: %d\n", portVal)
			if plan.Before != "" {
				fmt.Fprintf(cmd.OutOrStdout(), "Current:\n    %s\n\n", plan.Before)
			}
			fmt.Fprintln(cmd.OutOrStdout(), "Automatic remediation is not supported for this exposure type.")
			fmt.Fprintln(cmd.OutOrStdout(), plan.Reason)
			return nil

		case domain.RemediationTentative:
			fmt.Fprintln(cmd.OutOrStdout(), "Lantern Fix")
			fmt.Fprintln(cmd.OutOrStdout())
			fmt.Fprintf(cmd.OutOrStdout(), "Port: %d\n", portVal)
			if dryRunFlag {
				fmt.Fprintln(cmd.OutOrStdout(), "[WARN] Tentative Preview (Inferred Attribution)")
				fmt.Fprintln(cmd.OutOrStdout(), "Socket ownership could not be verified directly (unprivileged process inspection).")
				fmt.Fprintln(cmd.OutOrStdout(), "Attribution was inferred from Docker published port metadata.")
				fmt.Fprintln(cmd.OutOrStdout())
				fmt.Fprintf(cmd.OutOrStdout(), "Target: %s:%d\n\n", plan.File, plan.Line)
				fmt.Fprintf(cmd.OutOrStdout(), "Current:\n    %s\n\n", plan.Before)
				fmt.Fprintf(cmd.OutOrStdout(), "Proposed (Tentative):\n    %s\n\n", plan.After)
				fmt.Fprintf(cmd.OutOrStdout(), "This would modify:\n    %s\n\n", plan.File)
				fmt.Fprintln(cmd.OutOrStdout(), "Dry-run mode: strictly read-only, no changes will be made.")
				fmt.Fprintln(cmd.OutOrStdout(), "To enable live remediation, run as root/sudo to directly verify socket ownership.")
				return nil
			}

			fmt.Fprintln(cmd.OutOrStdout(), "Remediation cannot be safely applied:")
			fmt.Fprintf(cmd.OutOrStdout(), "    %s\n", plan.Reason)
			fmt.Fprintln(cmd.OutOrStdout())
			fmt.Fprintln(cmd.OutOrStdout(), "Live remediation is blocked for inferred attribution to prevent accidental file modification.")
			fmt.Fprintf(cmd.OutOrStdout(), "Use 'lantern fix %d --dry-run' to preview the tentative diff, or run as root/sudo to verify socket ownership.\n", portVal)
			if fixOS() == "linux" && fixEUID() != 0 {
				fmt.Fprintf(cmd.OutOrStdout(), "Socket ownership could not be verified without root. To apply this fix, re-run: sudo lantern fix %d\n", portVal)
				fmt.Fprintf(cmd.OutOrStdout(), "To preview the change without applying it: lantern fix %d --dry-run\n", portVal)
			}
			return nil

		case domain.RemediationUnsafe:
			fmt.Fprintln(cmd.OutOrStdout(), "Lantern Fix")
			fmt.Fprintln(cmd.OutOrStdout())
			fmt.Fprintf(cmd.OutOrStdout(), "Port: %d\n", portVal)
			fmt.Fprintln(cmd.OutOrStdout(), "Remediation cannot be safely applied:")
			fmt.Fprintf(cmd.OutOrStdout(), "    %s\n", plan.Reason)
			return nil

		case domain.RemediationSupported:
			fmt.Fprintln(cmd.OutOrStdout(), "Lantern Fix")
			fmt.Fprintln(cmd.OutOrStdout())
			fmt.Fprintf(cmd.OutOrStdout(), "Port: %d\n", portVal)
			fmt.Fprintf(cmd.OutOrStdout(), "Root cause: %s:%d\n\n", plan.File, plan.Line)
			fmt.Fprintf(cmd.OutOrStdout(), "Current:\n    %s\n\n", plan.Before)
			fmt.Fprintf(cmd.OutOrStdout(), "Proposed:\n    %s\n\n", plan.After)
			fmt.Fprintf(cmd.OutOrStdout(), "This will modify:\n    %s\n\n", plan.File)

			if dryRunFlag {
				backupPath, _ := remediation.DetermineBackupPath(plan.File)
				fmt.Fprintln(cmd.OutOrStdout(), "Dry-run mode: no changes will be made.")
				if backupPath != "" {
					fmt.Fprintf(cmd.OutOrStdout(), "Backup that would be created: %s\n", backupPath)
				}
				return nil
			}

			if !yesFlag {
				fmt.Fprintln(cmd.OutOrStdout(), "A backup will be created before modification.")
				fmt.Fprint(cmd.OutOrStdout(), "\nApply this change? [y/N]: ")

				reader := bufio.NewReader(cmd.InOrStdin())
				answer, _ := reader.ReadString('\n')
				answer = strings.TrimSpace(answer)

				if !strings.EqualFold(answer, "y") && !strings.EqualFold(answer, "yes") {
					fmt.Fprintln(cmd.OutOrStdout(), "Operation cancelled. No changes made.")
					return nil
				}
			}

			res, err := remediator.Apply(cmd.Context(), plan)
			if err != nil {
				if errors.Is(err, remediation.ErrFileChanged) {
					fmt.Fprintln(cmd.OutOrStdout(), "\nThe configuration file changed after analysis.")
					fmt.Fprintln(cmd.OutOrStdout())
					fmt.Fprintln(cmd.OutOrStdout(), "File:")
					fmt.Fprintf(cmd.OutOrStdout(), "    %s\n\n", plan.File)
					fmt.Fprintln(cmd.OutOrStdout(), "Lantern will not apply the planned change.")
					fmt.Fprintln(cmd.OutOrStdout())
					fmt.Fprintln(cmd.OutOrStdout(), "Please run:")
					fmt.Fprintf(cmd.OutOrStdout(), "    lantern fix %d\n\n", portVal)
					fmt.Fprintln(cmd.OutOrStdout(), "again to analyze the current configuration.")
					return nil
				}
				return fmt.Errorf("error applying fix: %w", err)
			}

			if !res.Success {
				fmt.Fprintf(cmd.OutOrStdout(), "\nChange applied, but verification failed: %s\nThe original file backup is available at: %s\n", res.ErrorMessage, res.BackupPath)
				return fmt.Errorf("remediation verification failed")
			}

			fmt.Fprintln(cmd.OutOrStdout(), "\nFix applied successfully.")
			fmt.Fprintln(cmd.OutOrStdout())
			fmt.Fprintln(cmd.OutOrStdout(), "Before:")
			fmt.Fprintf(cmd.OutOrStdout(), "    %s\n\n", res.BeforeState)
			fmt.Fprintln(cmd.OutOrStdout(), "After:")
			fmt.Fprintf(cmd.OutOrStdout(), "    %s\n\n", res.AfterState)
			fmt.Fprintf(cmd.OutOrStdout(), "Backup:\n    %s\n", res.BackupPath)
			return nil

		default:
			return fmt.Errorf("unknown remediation status: %s", plan.Status)
		}
	},
}

func init() {
	fixCmd.Flags().BoolVar(&dryRunFlag, "dry-run", false, "Preview planned remediation without modifying files")
	fixCmd.Flags().BoolVar(&diffFlag, "diff", false, "Output unified git diff for automated patching without modifying files")
	fixCmd.Flags().BoolVar(&yesFlag, "yes", false, "Explicitly approve applying the planned remediation or rollback non-interactively")
	fixCmd.Flags().StringVar(&rollbackFlag, "rollback", "", "Restore a verified backup file created by Lantern")
}
