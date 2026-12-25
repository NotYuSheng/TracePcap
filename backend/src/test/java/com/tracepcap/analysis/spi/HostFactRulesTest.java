package com.tracepcap.analysis.spi;

import static org.assertj.core.api.Assertions.assertThat;

import com.tracepcap.analysis.spi.OsFingerprintLookup.OsGuess;
import com.tracepcap.analysis.spi.WindowsLogonLookup.WindowsLogon;
import java.util.List;
import org.junit.jupiter.api.Test;

/** The shared rules every surface uses for a host's users, OS and role label (#1665). */
class HostFactRulesTest {

  private static WindowsLogon logon(String user, String evidence) {
    return new WindowsLogon(user, evidence, null, null, "USERS", "CORP", null, null, 1, false);
  }

  @Test
  void signedInAccounts_preferSignIns_ignoreCase_andLeaveLookupsOut() {
    var logons = List.of(logon("anna", "kerberos_as_req"), logon("ANNA", "kerberos_as_req"),
        logon("svc_backup", "ntlm_auth"), logon("bob", "ldap_dn"), logon("carol", "ldap_dn"));
    assertThat(WindowsLogonLookup.signedInAccounts(logons, "LAPTOP_DESKTOP")).containsExactly("anna", "svc_backup");
  }

  @Test
  void lookupsCountOnlyWithoutSignIns_andNeverOnAServer() {
    var lookups = List.of(logon("bob", "ldap_dn"), logon("carol", "ldap_dn"));
    assertThat(WindowsLogonLookup.signedInAccounts(lookups, "LAPTOP_DESKTOP")).containsExactly("bob", "carol");
    assertThat(WindowsLogonLookup.signedInAccounts(lookups, "SERVER")).isEmpty();
  }

  @Test
  void aGenericFingerprint_namesNoOs() {
    var generic = new OsGuess("10.0.0.5", "REQUEST", "Windows", "", "win", true, "p0f", 70, false, "s", "m", 3);
    assertThat(OsFingerprintLookup.bestByIp(List.of(generic))).isEmpty();
  }

  @Test
  void aRoleLabel_resolvesByAddressThenMac_andSaysWhetherItIsSettled() {
    var host = new HostClassificationLookup.HostFacts("10.0.0.7", "AA:BB:CC:00:00:07", null, null, null, null, null,
        null, 0, null, "SERVER", 50, List.of());
    var byMac = new RoleLabelLookup.RoleLabel("MAC", "aa:bb:cc:00:00:07", "Domain controller", null, false, false);
    var resolved = RoleLabelLookup.byHost(List.of(byMac), List.of(host)).get("10.0.0.7");
    assertThat(resolved.label()).isEqualTo("Domain controller");
    assertThat(resolved.status()).isEqualTo("unconfirmed");
    assertThat(new RoleLabelLookup.RoleLabel("IP", "x", "y", null, true, true).status()).isEqualTo("stale");
  }
}
