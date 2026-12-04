package com.example.training.reporting.service;

import com.example.training.reporting.model.Report;
import com.example.training.reporting.model.ReportHeader;
import com.example.training.reporting.repository.ReportRepository;
import com.example.training.reporting.security.CurrentUser;
import com.example.training.reporting.security.ReportAccessPolicy;
import java.util.List;
import org.springframework.stereotype.Service;

@Service
public class ReportService {

    private final ReportRepository reportRepository;
    private final ReportAccessPolicy accessPolicy;

    public ReportService(ReportRepository reportRepository, ReportAccessPolicy accessPolicy) {
        this.reportRepository = reportRepository;
        this.accessPolicy = accessPolicy;
    }

    public Report getReport(long reportId, CurrentUser user) {
        ReportHeader header = reportRepository.findHeader(reportId)
                .orElseThrow(() -> new ReportNotFoundException(reportId));
        return reportRepository.findReportById(reportId)
                .orElseThrow(() -> new ReportNotFoundException(reportId));
    }

    public List<ReportHeader> listTeamReports(String teamCode, CurrentUser user) {
        accessPolicy.assertTeamMember(user, teamCode);
        return reportRepository.findHeadersByTeam(teamCode);
    }

    public static class ReportNotFoundException extends RuntimeException {
        public ReportNotFoundException(long reportId) {
            super("Report not found: " + reportId);
        }
    }
}
