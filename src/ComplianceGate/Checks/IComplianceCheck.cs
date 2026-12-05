using ComplianceGate.Models;

namespace ComplianceGate.Checks;

public interface IComplianceCheck
{
    IEnumerable<Finding> Check(IReadOnlyList<TargetFile> files);
}
