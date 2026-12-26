package com.rhsa.manager.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

@ConfigurationProperties(prefix = "rhsa")
public class AppProperties {

    private String dataDir = "./data";
    private String inboxDir = "./data/inbox";
    private String reportDir = "./data/reports";
    private boolean verifyAfterImport = true;
    private Security security = new Security();
    private Ssh ssh = new Ssh();
    private Commands commands = new Commands();
    private Patch patch = new Patch();
    private Report report = new Report();
    private Verify verify = new Verify();
    private AppScan appScan = new AppScan();
    private Qualys qualys = new Qualys();
    private ImportCfg importing = new ImportCfg();
    private Backup backup = new Backup();
    private AlertCfg alerts = new AlertCfg();

    /** AUTO: offline first, ask the repository only when needed. OFFLINE: never ask it. REPO: always ask it. */
    public enum VerifyMode { AUTO, OFFLINE, REPO }

    public static class Verify {
        private VerifyMode mode = VerifyMode.AUTO;
        private int repoTimeoutSeconds = 180;
        public VerifyMode getMode() { return mode; }
        public void setMode(VerifyMode v) { mode = v; }
        public int getRepoTimeoutSeconds() { return repoTimeoutSeconds; }
        public void setRepoTimeoutSeconds(int v) { repoTimeoutSeconds = v; }
    }

    public static class AppScan {
        private boolean enabled = true;
        private boolean asRoot = false;
        private int timeoutSeconds = 600;
        private List<String> roots = new ArrayList<>(List.of("/opt", "/srv", "/home", "/usr/local", "/app", "/apps", "/data", "/u01", "/var/www"));
        private String libraries = "spring-.*|log4j.*|tomcat.*|logback-.*|jackson-.*|commons-.*|snakeyaml|struts2-.*|xstream|shiro-.*|netty-.*|bcp.*|h2|mysql-.*|postgresql|ojdbc.*";
        public boolean isEnabled() { return enabled; }
        public void setEnabled(boolean v) { enabled = v; }
        public boolean isAsRoot() { return asRoot; }
        public void setAsRoot(boolean v) { asRoot = v; }
        public int getTimeoutSeconds() { return timeoutSeconds; }
        public void setTimeoutSeconds(int v) { timeoutSeconds = v; }
        public List<String> getRoots() { return roots; }
        public void setRoots(List<String> v) { roots = v; }
        public String getLibraries() { return libraries; }
        public void setLibraries(String v) { libraries = v; }
    }

    public static class Qualys {
        private boolean scanAfterPatch = false;
        public boolean isScanAfterPatch() { return scanAfterPatch; }
        public void setScanAfterPatch(boolean v) { scanAfterPatch = v; }
    }

    public static class ImportCfg {
        /** The kinds of weekly file, when the week comes as several files */
        private List<String> fileKinds = List.of("HO", "HA", "VH");
        public List<String> getFileKinds() { return fileKinds; }
        public void setFileKinds(List<String> v) { fileKinds = v; }
        private boolean nonRhsa = true;
        private boolean followHostname = true;
        /** Time zone of the dates in the file. Qualys exports use UTC unless the user changed it. */
        private String timeZone = "UTC";
        /** Extra column names per field, for example trigram: ["Code appli"] */
        private Map<String, List<String>> columns = new HashMap<>();
        public String getTimeZone() { return timeZone; }
        public void setTimeZone(String v) { timeZone = v; }
        public Map<String, List<String>> getColumns() { return columns; }
        public void setColumns(Map<String, List<String>> v) { columns = v; }
        public boolean isNonRhsa() { return nonRhsa; }
        public void setNonRhsa(boolean v) { nonRhsa = v; }
        public boolean isFollowHostname() { return followHostname; }
        public void setFollowHostname(boolean v) { followHostname = v; }
    }

    public static class AlertCfg {
        /** Clocks differ a little: a detection this soon after the fix does not count as "after" */
        private int toleranceMinutes = 60;
        private int oldDetectionDays = 10;
        public int getToleranceMinutes() { return toleranceMinutes; }
        public void setToleranceMinutes(int v) { toleranceMinutes = v; }
        public int getOldDetectionDays() { return oldDetectionDays; }
        public void setOldDetectionDays(int v) { oldDetectionDays = v; }
    }

    public static class Backup {
        private int keep = 14;
        public int getKeep() { return keep; }
        public void setKeep(int v) { keep = v; }
    }

    public static class Security {
        private String adminUser = "admin";
        private String adminPassword = "";
        public String getAdminUser() { return adminUser; }
        public void setAdminUser(String v) { adminUser = v; }
        public String getAdminPassword() { return adminPassword; }
        public void setAdminPassword(String v) { adminPassword = v; }
    }

    public enum HostKeyMode { STRICT, ACCEPT_NEW, OFF }

    public static class Ssh {
        /** Servers with a real name have no SSH key: a person checks them */
        private boolean namedServersByHand = true;
        public boolean isNamedServersByHand() { return namedServersByHand; }
        public void setNamedServersByHand(boolean v) { namedServersByHand = v; }

        private String user = "rhsa";
        private int port = 22;
        private String key1Path;
        private String key1Passphrase;
        private String key2Path;
        private String key2Passphrase;
        private int connectTimeoutSeconds = 10;
        private int authTimeoutSeconds = 15;
        private int commandTimeoutSeconds = 900;
        private int unreachableRetries = 2;
        private int unreachableRetryDelaySeconds = 5;
        private int concurrency = 50;
        private HostKeyMode hostKeyMode = HostKeyMode.ACCEPT_NEW;
        private String knownHostsFile = "./data/known_hosts";
        private List<String> rebuildWindows = new ArrayList<>();

        public String getUser() { return user; }
        public void setUser(String v) { user = v; }
        public int getPort() { return port; }
        public void setPort(int v) { port = v; }
        public String getKey1Path() { return key1Path; }
        public void setKey1Path(String v) { key1Path = v; }
        public String getKey1Passphrase() { return key1Passphrase; }
        public void setKey1Passphrase(String v) { key1Passphrase = v; }
        public String getKey2Path() { return key2Path; }
        public void setKey2Path(String v) { key2Path = v; }
        public String getKey2Passphrase() { return key2Passphrase; }
        public void setKey2Passphrase(String v) { key2Passphrase = v; }
        public int getConnectTimeoutSeconds() { return connectTimeoutSeconds; }
        public void setConnectTimeoutSeconds(int v) { connectTimeoutSeconds = v; }
        public int getAuthTimeoutSeconds() { return authTimeoutSeconds; }
        public void setAuthTimeoutSeconds(int v) { authTimeoutSeconds = v; }
        public int getCommandTimeoutSeconds() { return commandTimeoutSeconds; }
        public void setCommandTimeoutSeconds(int v) { commandTimeoutSeconds = v; }
        public int getUnreachableRetries() { return unreachableRetries; }
        public void setUnreachableRetries(int v) { unreachableRetries = v; }
        public int getUnreachableRetryDelaySeconds() { return unreachableRetryDelaySeconds; }
        public void setUnreachableRetryDelaySeconds(int v) { unreachableRetryDelaySeconds = v; }
        public int getConcurrency() { return concurrency; }
        public void setConcurrency(int v) { concurrency = v; }
        public HostKeyMode getHostKeyMode() { return hostKeyMode; }
        public void setHostKeyMode(HostKeyMode v) { hostKeyMode = v; }
        public List<String> getRebuildWindows() { return rebuildWindows; }
        public void setRebuildWindows(List<String> v) { rebuildWindows = v; }
        public String getKnownHostsFile() { return knownHostsFile; }
        public void setKnownHostsFile(String v) { knownHostsFile = v; }
    }

    public static class Commands {
        private String osRelease = "cat /etc/redhat-release";
        private String sudoCheck = "sudo -n true";
        private String listSecurityDnf = "sudo -n dnf -q --refresh updateinfo list --security";
        private String listSecurityYum = "sudo -n yum -q updateinfo list security";
        private String installedSecurityDnf = "sudo -n dnf -q updateinfo list --security --installed";
        private String installedSecurityYum = "sudo -n yum -q updateinfo list security installed";
        private String checkUpdateDnf = "sudo -n dnf -q check-update";
        private String checkUpdateYum = "sudo -n yum -q check-update";
        private String securityAllDnf = "sudo -n dnf -y upgrade-minimal --security --setopt=install_weak_deps=False";
        private String securityAllYum = "sudo -n yum -y update-minimal --security";
        private String services = "systemctl list-units --type=service --all --no-legend --no-pager";
        private String ports = "ss -ltn";
        private String patchDnf = "sudo -n dnf -y upgrade-minimal --setopt=install_weak_deps=False {advisories}";
        private String patchYum = "sudo -n yum -y update-minimal {advisories}";
        private String patchPackagesDnf = "sudo -n dnf -y upgrade --setopt=install_weak_deps=False {packages}";
        private String patchPackagesYum = "sudo -n yum -y update {packages}";
        private String qualysScan = "sudo -n /usr/local/qualys/cloud-agent/bin/cloudagentctl.sh action=demand type=vm";
        private String needsRestarting = "sudo -n needs-restarting -r";
        private String reboot = "sudo -n shutdown -r +1";

        public String getOsRelease() { return osRelease; }
        public void setOsRelease(String v) { osRelease = v; }
        public String getSudoCheck() { return sudoCheck; }
        public void setSudoCheck(String v) { sudoCheck = v; }
        public String getListSecurityDnf() { return listSecurityDnf; }
        public void setListSecurityDnf(String v) { listSecurityDnf = v; }
        public String getListSecurityYum() { return listSecurityYum; }
        public void setListSecurityYum(String v) { listSecurityYum = v; }
        public String getInstalledSecurityDnf() { return installedSecurityDnf; }
        public void setInstalledSecurityDnf(String v) { installedSecurityDnf = v; }
        public String getInstalledSecurityYum() { return installedSecurityYum; }
        public void setInstalledSecurityYum(String v) { installedSecurityYum = v; }
        public String getCheckUpdateDnf() { return checkUpdateDnf; }
        public void setCheckUpdateDnf(String v) { checkUpdateDnf = v; }
        public String getCheckUpdateYum() { return checkUpdateYum; }
        public void setCheckUpdateYum(String v) { checkUpdateYum = v; }
        public String getSecurityAllDnf() { return securityAllDnf; }
        public void setSecurityAllDnf(String v) { securityAllDnf = v; }
        public String getSecurityAllYum() { return securityAllYum; }
        public void setSecurityAllYum(String v) { securityAllYum = v; }
        public String getServices() { return services; }
        public void setServices(String v) { services = v; }
        public String getPorts() { return ports; }
        public void setPorts(String v) { ports = v; }
        public String getPatchDnf() { return patchDnf; }
        public void setPatchDnf(String v) { patchDnf = v; }
        public String getPatchYum() { return patchYum; }
        public void setPatchYum(String v) { patchYum = v; }
        public String getPatchPackagesDnf() { return patchPackagesDnf; }
        public void setPatchPackagesDnf(String v) { patchPackagesDnf = v; }
        public String getPatchPackagesYum() { return patchPackagesYum; }
        public void setPatchPackagesYum(String v) { patchPackagesYum = v; }
        public String getQualysScan() { return qualysScan; }
        public void setQualysScan(String v) { qualysScan = v; }
        public String getNeedsRestarting() { return needsRestarting; }
        public void setNeedsRestarting(String v) { needsRestarting = v; }
        public String getReboot() { return reboot; }
        public void setReboot(String v) { reboot = v; }
    }

    public static class PatchGroup {
        private String name = "default";
        private String ipPrefix;
        private String hostnamePattern;
        private String trigram;
        private String env;
        private boolean autoPatch = false;
        private boolean autoReboot = false;
        private List<String> windows = new ArrayList<>();

        public String getName() { return name; }
        public void setName(String v) { name = v; }
        public String getIpPrefix() { return ipPrefix; }
        public void setIpPrefix(String v) { ipPrefix = v; }
        public String getTrigram() { return trigram; }
        public void setTrigram(String v) { trigram = v; }
        public String getEnv() { return env; }
        public void setEnv(String v) { env = v; }
        public String getHostnamePattern() { return hostnamePattern; }
        public void setHostnamePattern(String v) { hostnamePattern = v; }
        public boolean isAutoPatch() { return autoPatch; }
        public void setAutoPatch(boolean v) { autoPatch = v; }
        public boolean isAutoReboot() { return autoReboot; }
        public void setAutoReboot(boolean v) { autoReboot = v; }
        public List<String> getWindows() { return windows; }
        public void setWindows(List<String> v) { windows = v; }
    }

    public static class Patch {
        private boolean enabled = true;
        private int maxHostsPerWave = 100;
        private int retryAfterHours = 12;
        private List<PatchGroup> groups = new ArrayList<>();
        /** Packages the app must never change; * stands for anything */
        private List<String> neverTouch = new ArrayList<>(List.of("redhat-release*"));
        private int timeoutMinutes = 60;
        private int settleSeconds = 20;

        public List<String> getNeverTouch() { return neverTouch; }
        public void setNeverTouch(List<String> v) { neverTouch = v; }
        public int getTimeoutMinutes() { return timeoutMinutes; }
        public void setTimeoutMinutes(int v) { timeoutMinutes = v; }
        public int getSettleSeconds() { return settleSeconds; }
        public void setSettleSeconds(int v) { settleSeconds = v; }
        public boolean isEnabled() { return enabled; }
        public void setEnabled(boolean v) { enabled = v; }
        public int getMaxHostsPerWave() { return maxHostsPerWave; }
        public void setMaxHostsPerWave(int v) { maxHostsPerWave = v; }
        public int getRetryAfterHours() { return retryAfterHours; }
        public void setRetryAfterHours(int v) { retryAfterHours = v; }
        public List<PatchGroup> getGroups() { return groups; }
        public void setGroups(List<PatchGroup> v) { groups = v; }
    }

    public static class Report {
        private String emailTo = "";
        private String emailFrom = "rhsa-manager@localhost";
        private Map<String, Integer> slaDays = new HashMap<>(Map.of("5", 7, "4", 14, "3", 30, "2", 60, "1", 90));

        public String getEmailTo() { return emailTo; }
        public void setEmailTo(String v) { emailTo = v; }
        public String getEmailFrom() { return emailFrom; }
        public void setEmailFrom(String v) { emailFrom = v; }
        public Map<String, Integer> getSlaDays() { return slaDays; }
        public void setSlaDays(Map<String, Integer> v) { slaDays = v; }

        public int slaFor(String severity) {
            Integer d = severity == null ? null : slaDays.get(severity.trim());
            return d == null ? 30 : d;
        }
    }

    public String getDataDir() { return dataDir; }
    public void setDataDir(String v) { dataDir = v; }
    public String getInboxDir() { return inboxDir; }
    public void setInboxDir(String v) { inboxDir = v; }
    public String getReportDir() { return reportDir; }
    public void setReportDir(String v) { reportDir = v; }
    private int waitForFilesSeconds = 90;
    public int getWaitForFilesSeconds() { return waitForFilesSeconds; }
    public void setWaitForFilesSeconds(int v) { waitForFilesSeconds = v; }
    public boolean isVerifyAfterImport() { return verifyAfterImport; }
    public void setVerifyAfterImport(boolean v) { verifyAfterImport = v; }
    public Security getSecurity() { return security; }
    public void setSecurity(Security v) { security = v; }
    public Ssh getSsh() { return ssh; }
    public void setSsh(Ssh v) { ssh = v; }
    public Commands getCommands() { return commands; }
    public void setCommands(Commands v) { commands = v; }
    public Patch getPatch() { return patch; }
    public void setPatch(Patch v) { patch = v; }
    public Verify getVerify() { return verify; }
    public void setVerify(Verify v) { verify = v; }
    public AppScan getAppScan() { return appScan; }
    public void setAppScan(AppScan v) { appScan = v; }
    public Qualys getQualys() { return qualys; }
    public void setQualys(Qualys v) { qualys = v; }
    public ImportCfg getImporting() { return importing; }
    public void setImporting(ImportCfg v) { importing = v; }
    public AlertCfg getAlerts() { return alerts; }
    public void setAlerts(AlertCfg v) { alerts = v; }
    public Backup getBackup() { return backup; }
    public void setBackup(Backup v) { backup = v; }
    public Report getReport() { return report; }
    public void setReport(Report v) { report = v; }
}
