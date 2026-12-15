package export

import (
	"time"

	"github.com/huntandharden/OverTop/internal/detect"
	"github.com/huntandharden/OverTop/internal/storage"
)

const ocsfVersion = "1.1.0"

func ocsfSeverity(c detect.Confidence) int {
	switch c {
	case detect.High:
		return 4 // High
	case detect.Medium:
		return 3 // Medium
	}
	return 2 // Low
}

func ocsfMeta() Doc {
	return Doc{"version": ocsfVersion, "product": Doc{"name": "OverTop", "vendor_name": "OverTop"}}
}

// OCSFFromFinding maps a detection to an OCSF Detection Finding (class 2004).
func OCSFFromFinding(f detect.Finding, host string, at time.Time) Doc {
	return Doc{
		"category_uid": 2, "category_name": "Findings",
		"class_uid": 2004, "class_name": "Detection Finding",
		"activity_id": 1, "activity_name": "Create",
		"type_uid":    200401,
		"time":        at.UnixMilli(),
		"severity_id": ocsfSeverity(f.Confidence),
		"message":     f.Title,
		"metadata":    ocsfMeta(),
		"device":      Doc{"hostname": host},
		"finding_info": Doc{
			"uid": f.RuleID, "title": f.Title, "desc": f.Rationale,
			"attacks": []Doc{{"technique": Doc{"uid": f.Technique}}},
		},
		"evidences":  []Doc{{"process": Doc{"pid": f.PID, "name": f.Process, "cmd_line": f.CommandLine}}},
		"confidence": string(f.Confidence),
	}
}

// OCSFFromGovernorEvent maps an audit entry to an OCSF Process Activity event (class 1007,
// activity "Other").
func OCSFFromGovernorEvent(e storage.GovernorEvent, host string) Doc {
	return Doc{
		"category_uid": 1, "category_name": "System Activity",
		"class_uid": 1007, "class_name": "Process Activity",
		"activity_id": 99, "activity_name": e.Action,
		"type_uid":    100799,
		"time":        e.Timestamp.UnixMilli(),
		"severity_id": 1,
		"message":     e.Action + " " + e.Details,
		"metadata":    ocsfMeta(),
		"device":      Doc{"hostname": host},
		"process":     Doc{"pid": e.PID, "name": e.ProcessName},
		"unmapped":    Doc{"category": e.Category, "dry_run": e.DryRun},
	}
}
