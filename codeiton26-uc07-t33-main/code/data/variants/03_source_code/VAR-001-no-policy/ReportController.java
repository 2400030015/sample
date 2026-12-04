package com.example.training.reporting.web;

import com.example.training.reporting.model.Report;
import com.example.training.reporting.model.ReportHeader;
import com.example.training.reporting.security.CurrentUser;
import com.example.training.reporting.security.CurrentUserResolver;
import com.example.training.reporting.service.ReportService;
import java.util.List;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/reports")
public class ReportController {

    private final ReportService reportService;
    private final CurrentUserResolver currentUserResolver;

    public ReportController(ReportService reportService, CurrentUserResolver currentUserResolver) {
        this.reportService = reportService;
        this.currentUserResolver = currentUserResolver;
    }

    @GetMapping("/{reportId}")
    public ResponseEntity<Report> getReport(@PathVariable long reportId) {
        CurrentUser user = currentUserResolver.resolve();
        return ResponseEntity.ok(reportService.getReport(reportId, user));
    }

    @GetMapping("/team/{teamCode}")
    public ResponseEntity<List<ReportHeader>> listTeamReports(@PathVariable String teamCode) {
        CurrentUser user = currentUserResolver.resolve();
        return ResponseEntity.ok(reportService.listTeamReports(teamCode, user));
    }
}
