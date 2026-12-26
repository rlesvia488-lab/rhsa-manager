package com.rhsa.manager.audit;

import com.rhsa.manager.domain.AuditEvent;
import com.rhsa.manager.repo.AuditEventRepository;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Service;

@Service
public class AuditService {
    private final AuditEventRepository repo;

    public AuditService(AuditEventRepository repo) { this.repo = repo; }

    public static String currentUser() {
        Authentication a = SecurityContextHolder.getContext().getAuthentication();
        return a == null || a.getName() == null ? "system" : a.getName();
    }

    public void record(String action, String target, String details) { recordAs(currentUser(), action, target, details); }

    public void recordAs(String user, String action, String target, String details) {
        AuditEvent e = new AuditEvent();
        e.username = user;
        e.action = action;
        e.target = target;
        e.details = details == null ? null : details.substring(0, Math.min(details.length(), 4000));
        repo.save(e);
    }
}
