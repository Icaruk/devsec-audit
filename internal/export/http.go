package export

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/devsec-audit/devsec-audit/internal/report"
)

// HTTP sends the report as JSON to url using method (default POST).
func HTTP(ctx context.Context, rep *report.Report, url, method string) error {
	if method == "" {
		method = http.MethodPost
	}
	body, err := json.Marshal(rep)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Errorf("export_http: %s", resp.Status)
	}
	return nil
}
