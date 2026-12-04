package tui

import "fmt"

func RunLoadingSteps(stepLabels []string, execute func(int) error) error {
	fmt.Printf("\n  %s DrogonClaw\n\n", brandText(glyphBrand))
	for i, label := range stepLabels {
		if err := execute(i); err != nil {
			fmt.Printf("  %s %s\n\n", ToolOutputErrorStyle.Render(glyphFail), label)
			return err
		}
		fmt.Printf("  %s %s\n", ToolOutputSuccessStyle.Render(glyphDone), SidebarValueStyle.Render(label))
	}
	fmt.Println()
	return nil
}
