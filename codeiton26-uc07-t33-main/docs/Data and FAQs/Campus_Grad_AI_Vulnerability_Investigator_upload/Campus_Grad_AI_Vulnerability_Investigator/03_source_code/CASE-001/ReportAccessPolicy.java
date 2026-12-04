package com.example.training.reporting.security;

import com.example.training.reporting.model.ReportHeader;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.stereotype.Component;

@Component
public class ReportAccessPolicy {

    static final String ROLE_AUDITOR = "ROLE_REPORT_AUDITOR";
    static final String ROLE_RESTRICTED_READER = "ROLE_REPORT_RESTRICTED_READER";
    static final String CLASSIFICATION_RESTRICTED = "RESTRICTED";

    public void assertCanView(CurrentUser user, ReportHeader header) {
        if (user.hasRole(ROLE_AUDITOR)) {
            return;
        }
        if (!user.isMemberOf(header.teamCode())) {
            throw new AccessDeniedException(
                    "User " + user.userId() + " is not a member of team " + header.teamCode());
        }
        if (CLASSIFICATION_RESTRICTED.equals(header.classification())
                && !user.hasRole(ROLE_RESTRICTED_READER)) {
            throw new AccessDeniedException("Restricted report requires additional role");
        }
    }

    public void assertTeamMember(CurrentUser user, String teamCode) {
        if (user.hasRole(ROLE_AUDITOR) || user.isMemberOf(teamCode)) {
            return;
        }
        throw new AccessDeniedException("User " + user.userId() + " cannot list team " + teamCode);
    }
}
