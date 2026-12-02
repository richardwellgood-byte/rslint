package linter

import "github.com/web-infra-dev/rslint/internal/utils"

const (
	gib = uint64(1) << 30

	constrainedProgramMemoryBudget = 1200
	constrainedMaxAdmittedPrograms = 2
	standardProgramMemoryBudget    = 2600
	maxProgramMemoryBudget         = 3600
)

var hostMemoryLimitBytes = utils.EffectiveMemoryLimitBytes

func effectiveSchedulingLimits(gomaxprocs int) (memBudget int, maxPrograms int) {
	effectiveBytes, known := hostMemoryLimitBytes()
	return computeProgramSchedulingLimits(effectiveBytes, known, gomaxprocs)
}

// computeProgramSchedulingLimits scales the resident Program memory budget and
// active Program cap from effective physical/container memory and CPU count.
func computeProgramSchedulingLimits(effectiveBytes uint64, known bool, gomaxprocs int) (memBudget int, maxPrograms int) {
	cpuCap := max(1, gomaxprocs)
	maxProgs := min(cpuCap, maxAdmittedPrograms)
	switch {
	case !known:
		return defaultProgramMemoryBudget, maxProgs
	case effectiveBytes <= 4*gib:
		return constrainedProgramMemoryBudget, min(cpuCap, constrainedMaxAdmittedPrograms)
	case effectiveBytes <= 8*gib:
		return defaultProgramMemoryBudget, maxProgs
	case effectiveBytes <= 16*gib:
		span := standardProgramMemoryBudget - defaultProgramMemoryBudget
		return defaultProgramMemoryBudget + int((effectiveBytes-8*gib)*uint64(span)/(8*gib)), maxProgs
	case effectiveBytes < 48*gib:
		span := maxProgramMemoryBudget - standardProgramMemoryBudget
		return standardProgramMemoryBudget + int((effectiveBytes-16*gib)*uint64(span)/(32*gib)), maxProgs
	default:
		return maxProgramMemoryBudget, maxProgs
	}
}
