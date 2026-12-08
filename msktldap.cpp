/*
 *----------------------------------------------------------------------------
 *
 * msktldap.cpp
 *
 * (C) 2004-2006 Dan Perry (dperry@pppl.gov)
 * (C) 2006 Brian Elliott Finley (finley@anl.gov)
 * (C) 2009-2010 Doug Engert (deengert@anl.gov)
 * (C) 2010 James Y Knight (foom@fuhm.net)
 * (C) 2010-2013 Ken Dreyer <ktdreyer at ktdreyer.com>
 * (C) 2012-2017 Mark Proehl <mark at mproehl.net>
 * (C) 2012-2017 Olaf Flebbe <of at oflebbe.de>
 * (C) 2013-2017 Daniel Kobras <d.kobras at science-computing.de>
 *
    This program is free software; you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation; either version 2 of the License, or
    (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with this program; if not, write to the Free Software
    Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA  02110-1301  USA
 *
 *-----------------------------------------------------------------------------
 */

#include "msktutil.h"
#include <algorithm>
#include <sstream>
#include <iostream>

void get_default_ou(msktutil_flags *flags)
{
    /* If OU was given explicitly, we just need to make sure it's a
     * valid dn below our base dn. DN components are case-insensitive,
     * and AD's own reported base_dn may not match the case the OU was
     * typed in, so compare lowercased copies rather than raw bytes --
     * otherwise a correctly-qualified OU gets the base dn appended a
     * second time.
     */
    if (!flags->ldap_ou.empty()) {
        std::string ou_lower = flags->ldap_ou;
        std::string base_lower = flags->base_dn;
        std::transform(ou_lower.begin(), ou_lower.end(), ou_lower.begin(), ::tolower);
        std::transform(base_lower.begin(), base_lower.end(), base_lower.begin(), ::tolower);
        if (!ends_with(ou_lower, base_lower))
            flags->ldap_ou = flags->ldap_ou + "," + flags->base_dn;
        VERBOSE("Using OU: %s", flags->ldap_ou.c_str());
        return;
    }

    /* Otherwise, probe AD for its default OU */

    LDAPConnection *ldap = flags->ldap;

    std::string wkguid;
    if (flags->use_service_account) {
        wkguid = sform("<WKGUID=a9d1ca15768811d1aded00c04fd8d5cd,%s>",
                       flags->base_dn.c_str());
    } else {
        wkguid = sform("<WKGUID=aa312825768811d1aded00c04fd8d5cd,%s>",
                       flags->base_dn.c_str());
    }
    LDAPMessage *mesg = ldap->search(wkguid, LDAP_SCOPE_BASE,
                                     "objectClass=*",
                                     "distinguishedName");

    std::string dn;
    if (ldap->count_entries(mesg) == 1) {
        mesg = ldap->first_entry(mesg);
        dn = ldap->get_one_val(mesg, "distinguishedName");
    }
    ldap_msgfree(mesg);
    if (dn.empty()) {
        fprintf(stderr,
                "Warning: could not get default %s OU from AD.\n",
                flags->use_service_account ? "user" : "computer"
            );
        std::string default_ou = flags->use_service_account ?
                                 "CN=Users," : "CN=Computers,";
        flags->ldap_ou = default_ou + flags->base_dn;
    } else {
        flags->ldap_ou = dn;
    }
    VERBOSE("Determined default OU: %s", flags->ldap_ou.c_str());
}


void ldap_get_base_dn(msktutil_flags *flags)
{
    if (flags->base_dn.empty()) {
        std::string out;

        bool first = true;
        std::string &base = flags->realm_name;
        size_t last_pos = 0;
        do {
            size_t pos = base.find('.', last_pos);
            if (first) {
                out.append("dc=");
                first = false;
            } else
                out.append(",dc=");
            out.append(base.substr(last_pos, pos - last_pos));
            last_pos = pos + 1;
        } while (last_pos != 0);

        flags->base_dn = out;
        VERBOSE("Determined default LDAP base: %s", flags->base_dn.c_str());
    }
}

void ldap_cleanup(msktutil_flags *flags)
{
    VERBOSE("Disconnecting from LDAP server");
    delete flags->ldap;
    flags->ldap = NULL;
}

LDAPMessage* ldap_get_account_attrs(const msktutil_flags* flags,
                                    const char **attrs)
{
    std::string filter = sform("(&(|(objectCategory=Computer)"
                               "(objectCategory=User)"
                               "(objectCategory=msDS-GroupManagedServiceAccount))"
                               "(sAMAccountName=%s))",
                               flags->sAMAccountName.c_str());
    return flags->ldap->search(flags->base_dn,
                               LDAP_SCOPE_SUBTREE,
                               filter,
                               attrs);
}

LDAPMessage* ldap_get_account_attrs(const msktutil_flags* flags,
                                    const std::string& attr)
{
    std::string filter = sform("(&(|(objectCategory=Computer)"
                               "(objectCategory=User)"
                               "(objectCategory=msDS-GroupManagedServiceAccount))"
                               "(sAMAccountName=%s))",
                               flags->sAMAccountName.c_str());
    return flags->ldap->search(flags->base_dn,
                               LDAP_SCOPE_SUBTREE,
                               filter, attr);
}


/* Removes every servicePrincipalName value from the account's AD
 * entry except those in <keep_principals> (so, with an empty list,
 * removes all of them -- the original behavior). Keeping
 * host/<hostname> around for a machine account matters beyond the
 * local keytab: if nothing in AD maps that SPN to this account
 * anymore, the KDC can't resolve it for ANY client trying to reach
 * this host over Kerberos, regardless of what's in its keytab. */
int ldap_flush_principals(msktutil_flags *flags,
                          const std::vector<std::string> &keep_principals)
{
    std::string dn;

    VERBOSE("Flushing principals from LDAP entry");
    LDAPMessage *mesg = ldap_get_account_attrs(flags, "distinguishedName");

    if (flags->ldap->count_entries(mesg) == 1) {
        mesg = flags->ldap->first_entry(mesg);
        dn = flags->ldap->get_one_val(mesg, "distinguishedName");
    }
    ldap_msgfree(mesg);
    if (dn.empty()) {
        fprintf(stderr,
                "Error: an account for %s was not found\n",
                flags->sAMAccountName.c_str()
            );
        return -1;
    }

    if (keep_principals.empty()) {
        int ret = flags->ldap->flush_attr_no_check(dn, "servicePrincipalName");

        /* Ignore if the attribute doesn't exist, that just means that
         * it's already empty */
        if (ret != LDAP_SUCCESS && ret != LDAP_NO_SUCH_ATTRIBUTE) {
            flags->ldap->print_diagnostics("ldap_modify_ext_s failed", ret);
            return -1;
        }
        return 0;
    }

    for (size_t i = 0; i < flags->ad_principals.size(); ++i) {
        const std::string &spn = flags->ad_principals[i];
        bool keep = false;
        for (size_t j = 0; j < keep_principals.size(); ++j) {
            if (spn == keep_principals[j]) {
                keep = true;
                break;
            }
        }
        if (keep) {
            continue;
        }

        int ret = flags->ldap->remove_attr(dn, "servicePrincipalName", spn);
        if (ret != LDAP_SUCCESS) {
            flags->ldap->print_diagnostics("ldap_modify_ext_s failed", ret);
            return -1;
        }
    }

    return 0;
}


krb5_kvno ldap_get_kvno(msktutil_flags *flags)
{
    krb5_kvno kvno = KVNO_FAILURE;
    LDAPConnection *ldap = flags->ldap;

    LDAPMessage *mesg = ldap_get_account_attrs(flags, "msDS-KeyVersionNumber");
    if (ldap->count_entries(mesg) == 1) {
        mesg = flags->ldap->first_entry(mesg);
        std::string kvno_str = flags->ldap->get_one_val(mesg,
                                                        "msDS-KeyVersionNumber");
        if (!kvno_str.empty()) {
            kvno = (krb5_kvno) atoi(kvno_str.c_str());
            VERBOSE("Found kvno: %d", kvno);
        }
    }
    ldap_msgfree(mesg);

    return kvno;
}


time_t ldap_get_pwdLastSet(msktutil_flags *flags)
{
    time_t pwdLastSet = 0;

    const char *attrs[] = {"pwdLastSet", NULL};
    LDAPConnection *ldap = flags->ldap;

    LDAPMessage *mesg = ldap_get_account_attrs(flags, attrs);

    if (ldap->count_entries(mesg) == 1) {
        mesg = ldap->first_entry(mesg);
        std::string pwdLastSet_str = ldap->get_one_val(mesg, "pwdLastSet");

        /* Empty isn't a FILETIME -- nothing to convert or log. */
        if (!pwdLastSet_str.empty()) {
            pwdLastSet = filetime_to_unix_time(strtoll(pwdLastSet_str.c_str(),
                                                      NULL, 10));
            char buf[32];
            strftime(buf, sizeof(buf), "%F %T", localtime(&pwdLastSet));
            VERBOSE("pwdLastSet: %s", buf);
        }
    }
    ldap_msgfree(mesg);
    return pwdLastSet;
}


int ldap_simple_set_attr(const std::string &dn,
                         const std::string &attrName,
                         const std::string &val,
                         msktutil_flags *flags)
{
    int ret = flags->ldap->simple_set_attr(dn, attrName, val);

    if (ret != LDAP_SUCCESS) {
        fprintf(stderr, "WARNING: LDAP modification of %s\n", dn.c_str());
        fprintf(stderr, "         failed while trying to change %s to %s.\n",
                attrName.c_str(), val.c_str());
        fprintf(stderr, "         Error was: %s\n", ldap_err2string(ret));
        fprintf(stderr, "         --> Do you have enough privileges?\n");
        fprintf(stderr, "         --> You might try re-\"kinit\"ing.\n");
        if (!flags->user_creds_only) {
            fprintf(stderr, "         --> Maybe you should try again with "
                    "--user-creds-only?\n");
        }

        if (attrName == "userPrincipalName") {
            fprintf(stderr, "ERROR:   Can't continue with wrong UPN\n");
            exit(1);
        } else {
            fprintf(stderr, "         Continuing anyway ...\n");
        }
    }

    return ret;
}


int ldap_set_supportedEncryptionTypes(const std::string &dn,
                                      msktutil_flags *flags)
{
    int ret;

    if (flags->ad_supportedEncryptionTypes !=
        flags->supportedEncryptionTypes) {
        std::string supportedEncryptionTypes = sform("%d",
                                                     flags->supportedEncryptionTypes);

        ret = ldap_simple_set_attr(dn, "msDs-supportedEncryptionTypes",
                                   supportedEncryptionTypes, flags);
        if (ret == LDAP_SUCCESS) {
            flags->ad_enctypes = VALUE_ON;
            flags->ad_supportedEncryptionTypes =
                flags->supportedEncryptionTypes;
        }
    } else {
        VERBOSE("No need to change msDs-supportedEncryptionTypes they "
                "are %s",
                describe_ms_kerb_enctypes(flags->ad_supportedEncryptionTypes).c_str());
        ret = LDAP_SUCCESS;
    }

    return ret;
}


int ldap_set_userAccountControl_flag(const std::string &dn,
                                     int mask,
                                     msktutil_val value,
                                     msktutil_flags *flags)
{
    int ret;
    unsigned new_userAcctFlags;

    /* Skip this value if its not to change */
    if (value == VALUE_IGNORE) {
        return 0;
    }
    new_userAcctFlags = flags->ad_userAccountControl;

    switch (value) {
        case VALUE_ON:
            VERBOSE("Setting userAccountControl bit at 0x%x to 0x%x",
                    mask,
                    value);
            new_userAcctFlags |= mask;
            break;
        case VALUE_OFF:
            VERBOSE("Setting userAccountControl bit at 0x%x to 0x%x",
                    mask,
                    value);
            new_userAcctFlags &= ~mask;
            break;
        case VALUE_IGNORE:
            /* Unreachable */
            break;
    }

    if (new_userAcctFlags != flags->ad_userAccountControl) {
        std::string new_userAcctFlags_string = sform("%d", new_userAcctFlags);

        ret = flags->ldap->simple_set_attr(dn,
                                           "userAccountControl",
                                           new_userAcctFlags_string);
        if (ret == LDAP_SUCCESS) {
            flags->ad_userAccountControl = new_userAcctFlags;
        }
    } else {
        VERBOSE("userAccountControl not changed 0x%x", new_userAcctFlags);
        ret = LDAP_SUCCESS;
    }

    return ret;
}


int ldap_add_principal(const std::string &principal, msktutil_flags *flags)
{
    int ret;
    LDAPConnection *ldap = flags->ldap;
    std::string dn = flags->ad_dn;

    VERBOSE("Checking that adding principal %s to %s won't cause a conflict",
            principal.c_str(),
            flags->sAMAccountName.c_str());
    std::string filter = sform("(servicePrincipalName=%s)", principal.c_str());
    LDAPMessage *mesg = ldap->search(flags->base_dn,
                                     LDAP_SCOPE_SUBTREE,
                                     filter,
                                     "distinguishedName");
    int num_entries = ldap->count_entries(mesg);
    switch (num_entries) {
        case 0:
            VERBOSE("Adding principal %s to LDAP entry", principal.c_str());
            ret = ldap->add_attr(dn, "servicePrincipalName", principal);
            if (ret != LDAP_SUCCESS) {
                fprintf(stderr, "WARNING: LDAP modification of %s\n", dn.c_str());
                fprintf(stderr, "         failed while trying to add servicePrincipalName %s.\n", principal.c_str());
                fprintf(stderr, "         Error was: %s\n", ldap_err2string(ret));
                fprintf(stderr, "         --> Do you have enough privileges?\n");
                fprintf(stderr, "         --> You might try re-\"kinit\"ing.\n");
                if (!flags->user_creds_only) {
                    fprintf(stderr, "         --> Maybe you should try again with --user-creds-only?\n");
                }
            } else {
                flags->ad_principals.push_back(principal);
            }
            break;
        case 1: {
            /* Check if we are the owner of the this principal or
             * not */
            mesg = ldap->first_entry(mesg);
            std::string found_dn = flags->ldap->get_one_val(mesg,
                                                            "distinguishedName");
            if (found_dn.empty()) {
                fprintf(stderr,
                        "Error: inconsistent LDAP entry: No DN value present\n"
                    );
                ret = -1;
            } else if (dn != found_dn) {
                fprintf(stderr,
                        "Error: another account (%s) has the "
                        "principal %s\n",
                        found_dn.c_str(),
                        principal.c_str()
                    );
                ret = -1;
            } else
                ret = 0;
            break;
        }
        default:
            fprintf(stderr,
                    "Error: multiple (%d) LDAP entries were found containing "
                    "the principal %s\n",
                    num_entries,
                    principal.c_str()
                );
            ret = num_entries;
    }
    ldap_msgfree(mesg);
    return ret;
}

int ldap_remove_principal(const std::string &principal, msktutil_flags *flags)
{
    VERBOSE("Removing servicePrincipalName %s from %s",
            principal.c_str(),
            flags->ad_dn.c_str());

    int ret = flags->ldap->remove_attr(flags->ad_dn,
                                       "servicePrincipalName",
                                       principal);
    if (ret == LDAP_SUCCESS) {
        flags->ad_principals.erase(
            std::remove(flags->ad_principals.begin(),
                        flags->ad_principals.end(),
                        principal),
            flags->ad_principals.end()
            );
    }
    return ret;
}


void ldap_update_account(msktutil_flags *flags)
{
    const std::string &dn = flags->ad_dn;

    if (flags->use_service_account) {
        VERBOSE("Inspecting (and updating) service account attributes");
    } else {
        VERBOSE("Inspecting (and updating) computer account attributes");
    }

    /*  NOTE: failures to set all the attributes in this function are
     *  ignored, for better or worse... But failure to set
     *  userPrincipalName is not ignored */

    /* don't set dnsHostName on service accounts or if requested not to do it */
    if (!flags->use_service_account && !flags->dont_update_dnshostname) {
        if (!flags->hostname.empty() &&
            flags->hostname != flags->ad_dnsHostName) {
            ldap_simple_set_attr(dn, "dNSHostName", flags->hostname, flags);
        }
    }

    if (!flags->description.empty()) {
        ldap_simple_set_attr(dn, "description", flags->description, flags);
    }

    /* --os-name/--os-version: already rejected in main() unless this
     * is a machine account with --user-creds-only, and finalize_exec()
     * has already filled in an empty value via get_default_os_info()
     * if none was given on the command line. */
    if (flags->set_os_name) {
        ldap_simple_set_attr(dn, "operatingSystem", flags->os_name, flags);
    }
    if (flags->set_os_version) {
        ldap_simple_set_attr(dn, "operatingSystemVersion", flags->os_version, flags);
    }

    if (flags->set_userPrincipalName) {
        std::string new_userPrincipalName;
        if (flags->userPrincipalName.find("@") != std::string::npos) {
            new_userPrincipalName = flags->userPrincipalName;
        } else {
            new_userPrincipalName = sform("%s@%s",
                                          flags->userPrincipalName.c_str(),
                                          flags->realm_name.c_str());
        }
        if (flags->ad_userPrincipalName != new_userPrincipalName) {
            ldap_simple_set_attr(dn, "userPrincipalName",
                                 new_userPrincipalName, flags);
        }
    }
    ldap_set_supportedEncryptionTypes(dn, flags);

    msktutil_val des_only;
    if (flags->supportedEncryptionTypes == MS_KERB_DES_ENCTYPES) {
        des_only = VALUE_ON;
    } else {
        des_only = VALUE_OFF;
    }

    ldap_set_userAccountControl_flag(dn, UF_USE_DES_KEY_ONLY, des_only, flags);
    /* If msDS-supportedEncryptionTypes isn't set and the write above
     * didn't succeed (ad_enctypes still VALUE_OFF), fall back to the
     * same default ldap_read_account() uses for the same situation. */
    if (flags->ad_enctypes == VALUE_OFF) {
        flags->ad_supportedEncryptionTypes = DEFAULT_MS_KERB_ENCTYPES;
    }

    ldap_set_userAccountControl_flag(dn,
                                     UF_NO_AUTH_DATA_REQUIRED,
                                     flags->no_pac,
                                     flags);
    ldap_set_userAccountControl_flag(dn,
                                     UF_TRUSTED_FOR_DELEGATION,
                                     flags->delegate,
                                     flags);
    ldap_set_userAccountControl_flag(dn,
                                     UF_DONT_EXPIRE_PASSWORD,
                                     flags->dont_expire_password,
                                     flags);
    ldap_set_userAccountControl_flag(dn,
                                     UF_ACCOUNT_DISABLE,
                                     flags->disable_account,
                                     flags);
}

template<typename T, size_t N>
T * myend(T (&ra)[N]) {
    return ra + N;
}

/* Fetches the account's current servicePrincipalName and
 * userPrincipalName values from AD into flags->ad_principals and
 * flags->userPrincipalName. Narrower than ldap_read_account() -- just
 * these two attributes, none of its enctype/userAccountControl
 * validation -- so it's safe and cheap to call from a context (flush,
 * delete) that just needs to know what this account's principals
 * currently are. Returns false if the account couldn't be found. */
bool ldap_fetch_account_principals(msktutil_flags *flags)
{
    LDAPConnection *ldap = flags->ldap;
    const char *attrs[] = {"servicePrincipalName",
                           "userPrincipalName",
                           NULL};

    LDAPMessage *mesg = ldap_get_account_attrs(flags, attrs);

    if (ldap->count_entries(mesg) != 1) {
        ldap_msgfree(mesg);
        return false;
    }
    mesg = ldap->first_entry(mesg);

    std::vector<std::string> vals = ldap->get_all_vals(mesg,
                                                       "servicePrincipalName");
    for (size_t i = 0; i < vals.size(); ++i) {
        flags->ad_principals.push_back(normalize_host_spn(vals[i]));
        VERBOSE("Found servicePrincipalName: %s", vals[i].c_str());
    }

    if (flags->set_userPrincipalName) {
        VERBOSE("User principal specified on command line");
    } else {
        std::string upn = ldap->get_one_val(mesg, "userPrincipalName");
        if (!upn.empty()) {
            VERBOSE("Found userPrincipalName: %s", upn.c_str());
            /* Only strip a realm suffix that matches our local realm.
             * An enterprise UPN's suffix doesn't match the realm, and
             * must be preserved so add_principal_keytab() can tell it
             * apart from a classic UPN. */
            if (is_in_realm(upn, flags)) {
                size_t pos = upn.rfind('@');
                upn.erase(pos);
            }
            flags->userPrincipalName = upn.c_str();
        }
    }
    ldap_msgfree(mesg);
    return true;
}

/* Formats a binary SID (as read from an LDAP objectSid;binary attribute)
 * into its canonical "S-<revision>-<identifier-authority>-<sub-authority>..."
 * string form. Returns "" if the value isn't shaped like a SID. */
static std::string sid_to_string(const std::vector<unsigned char> &sid)
{
    if (sid.size() < 8) {
        return "";
    }
    const unsigned char *data = &sid[0];

    unsigned int revision = data[0];
    unsigned int sub_auth_count = data[1];
    if (sid.size() != 8 + sub_auth_count * 4u) {
        return "";
    }

    unsigned long long authority = 0;
    for (int i = 0; i < 6; ++i) {
        authority = (authority << 8) | data[2 + i];
    }

    std::stringstream ss;
    ss << "S-" << revision << "-" << authority;
    for (unsigned int i = 0; i < sub_auth_count; ++i) {
        unsigned int sub_auth =
            (unsigned int) data[8 + i * 4] |
            ((unsigned int) data[8 + i * 4 + 1] << 8) |
            ((unsigned int) data[8 + i * 4 + 2] << 16) |
            ((unsigned int) data[8 + i * 4 + 3] << 24);
        ss << "-" << sub_auth;
    }
    return ss.str();
}

bool ldap_read_account(msktutil_flags *flags)
{
    LDAPMessage *mesg;
    const char *machine_attrs[] = {"distinguishedName",
                                   "objectSid;binary",
                                   "dNSHostName",
                                   "msDs-supportedEncryptionTypes",
                                   "userAccountControl",
                                   "servicePrincipalName",
                                   "userPrincipalName",
                                   "msDS-KeyVersionNumber",
                                   NULL};
    const char *user_attrs[] = {"distinguishedName",
                                "objectSid;binary",
                                "msDs-supportedEncryptionTypes",
                                "userAccountControl",
                                "servicePrincipalName",
                                "userPrincipalName",
                                "unicodePwd",
                                "msDS-KeyVersionNumber",
                                NULL};
    const char *gmsa_attrs[] = {"distinguishedName",
                                "objectSid;binary",
                                "dNSHostName",
                                "msDs-supportedEncryptionTypes",
                                "userAccountControl",
                                "servicePrincipalName",
                                "msDS-KeyVersionNumber",
                                "msDS-ManagedPassword;binary",
                                NULL};

    LDAPConnection *ldap = flags->ldap;

    if (flags->use_gmsa) {
        VERBOSE("Checking that a group-managed service account for %s exists",
                flags->sAMAccountName.c_str());
        mesg = ldap_get_account_attrs(flags, gmsa_attrs);
    } else if (flags->use_service_account) {
        VERBOSE("Checking that a service account for %s exists",
                flags->sAMAccountName.c_str());
        mesg = ldap_get_account_attrs(flags, user_attrs);
    } else {
        VERBOSE("Checking that a computer account for %s exists",
                flags->sAMAccountName.c_str());
        mesg = ldap_get_account_attrs(flags, machine_attrs);
    }

    if (ldap->count_entries(mesg) == 0) {
        return false;
    }

    /* Account already exists */
    if (flags->use_gmsa) {
        VERBOSE("Found group-managed service account");
    } else if (flags->use_service_account) {
        VERBOSE("Found service account");
    } else {
        VERBOSE("Found computer account");
    }
    mesg = ldap->first_entry(mesg);
    flags->ad_dn = ldap->get_one_val(mesg, "distinguishedName");
    VERBOSE("Account DN: %s", flags->ad_dn.c_str());

    std::vector<unsigned char> objectSid =
        ldap->get_one_val_binary(mesg, "objectSid;binary");
    if (!objectSid.empty()) {
        VERBOSE("Account SID: %s", sid_to_string(objectSid).c_str());
    }

    std::string uac = ldap->get_one_val(mesg, "userAccountControl");
    if (!uac.empty()) {
        flags->ad_userAccountControl = atoi(uac.c_str());
        VERBOSE("Found userAccountControl: 0x%x", flags->ad_userAccountControl);
    }

    std::string kvno_str = ldap->get_one_val(mesg, "msDS-KeyVersionNumber");
    if (!kvno_str.empty()) {
        flags->ad_kvno = (krb5_kvno) atoi(kvno_str.c_str());
        VERBOSE("Found kvno: %d", flags->ad_kvno);
    }

    if (flags->use_gmsa) {
        flags->ad_managed_password_blob =
            ldap->get_one_val_binary(mesg, "msDS-ManagedPassword;binary");
        if (!flags->ad_managed_password_blob.empty()) {
            VERBOSE("Found msDS-ManagedPassword (%lu bytes)",
                    (unsigned long) flags->ad_managed_password_blob.size());
        }
    }

    /* UF_USE_DES_KEY_ONLY can be set via ADUC independently of
     * msDs-supportedEncryptionTypes (which may or may not also have
     * explicit DES bits set) -- check it unconditionally, not just
     * when msDs-supportedEncryptionTypes happens to be unset. Ask the
     * library rather than assume DES is unsupported: on a build that
     * can still use at least one DES variant, "DES-only" is still
     * satisfiable. */
    if ((flags->ad_userAccountControl & UF_USE_DES_KEY_ONLY) &&
        unsupported_ms_kerb_enctypes(MS_KERB_DES_ENCTYPES) ==
            MS_KERB_DES_ENCTYPES) {
        fprintf(stderr,
                "Error: %s is flagged UF_USE_DES_KEY_ONLY in "
                "userAccountControl, but DES is not supported by "
                "the local Kerberos library\n",
                flags->sAMAccountName.c_str()
            );
        ldap_msgfree(mesg);
        exit(1);
    }

    /* save the current msDs-supportedEncryptionTypes */
    std::string supportedEncryptionTypes =
        flags->ldap->get_one_val(mesg, "msDs-supportedEncryptionTypes");
    if (!supportedEncryptionTypes.empty()) {
        flags->ad_supportedEncryptionTypes = atoi(supportedEncryptionTypes.c_str());
        flags->ad_enctypes = VALUE_ON; /* actual value found in AD */
        VERBOSE("Found supportedEncryptionTypes: %s",
                describe_ms_kerb_enctypes(flags->ad_supportedEncryptionTypes).c_str());

        /* This was set outside of this run (by AD/ADUC, a previous
         * msktutil run against an older Kerberos library, or anything
         * else) -- if it includes an enctype we can no longer use,
         * fail now, before touching the account, rather than crash
         * later mid-keytab-write having already changed the password
         * and/or servicePrincipalName. */
        unsigned int unsupported =
            unsupported_ms_kerb_enctypes(flags->ad_supportedEncryptionTypes);
        if (unsupported) {
            fprintf(stderr,
                    "Error: msDs-supportedEncryptionTypes on %s is %s, "
                    "which includes enctype(s) %s not supported by "
                    "the local Kerberos library\n",
                    flags->sAMAccountName.c_str(),
                    describe_ms_kerb_enctypes(flags->ad_supportedEncryptionTypes).c_str(),
                    describe_ms_kerb_enctypes(unsupported).c_str()
                );
            ldap_msgfree(mesg);
            exit(1);
        }
    } else {
        /* Not in current LDAP entry; this is msktutil's own default
         * for an account with no msDs-supportedEncryptionTypes set at
         * all, matching the default AD/the KDC itself assumes in that
         * case regardless of domain functional level. */
        flags->ad_supportedEncryptionTypes = DEFAULT_MS_KERB_ENCTYPES;
        flags->ad_enctypes = VALUE_OFF; /* this is the assumed default */
        VERBOSE("Assuming default supportedEncryptionTypes: %s",
                describe_ms_kerb_enctypes(flags->ad_supportedEncryptionTypes).c_str());
    }

    if (flags->use_gmsa || !flags->use_service_account) {
        /* Save current dNSHostName */
        flags->ad_dnsHostName = ldap->get_one_val(mesg, "dNSHostName");
        if (!flags->ad_dnsHostName.empty()) {
            VERBOSE("Found dNSHostName: %s", flags->ad_dnsHostName.c_str());
        }
    }

    /* Save current servicePrincipalName and userPrincipalName
     * attrs */
    std::vector<std::string> vals = ldap->get_all_vals(mesg,
                                                       "servicePrincipalName");
    for (size_t i = 0; i < vals.size(); ++i) {
        flags->ad_principals.push_back(normalize_host_spn(vals[i]));
        VERBOSE("Found servicePrincipalName: %s", vals[i].c_str());
    }

    flags->ad_userPrincipalName = ldap->get_one_val(mesg, "userPrincipalName");
    if (!flags->ad_userPrincipalName.empty()) {
        VERBOSE("Found userPrincipalName: %s",
                flags->ad_userPrincipalName.c_str());
    }

    if (flags->set_userPrincipalName) {
        VERBOSE("User principal specified on command line");
    } else if (!flags->ad_userPrincipalName.empty()) {
        std::string upn = flags->ad_userPrincipalName;
        /* Only strip a realm suffix that matches our local realm.
         * An enterprise UPN's suffix doesn't match the realm, and
         * must be preserved so add_principal_keytab() can tell it
         * apart from a classic UPN. */
        if (is_in_realm(upn, flags)) {
            size_t pos = upn.rfind('@');
            upn.erase(pos);
        }
        /* update userPrincipalName for salt generation */
        flags->userPrincipalName = upn;
    }
    ldap_msgfree(mesg);
    return true;
}

void ldap_create_account(msktutil_flags *flags)
{
    get_default_ou(flags);

    const char *vals_objectClass[] = {"top",
                                      "person",
                                      "organizationalPerson",
                                      "user"};

    std::vector<std::string> v_user_objectClass(vals_objectClass,
                                                myend(vals_objectClass));
    std::vector<std::string> v_machine_objectClass(vals_objectClass,
                                                   myend(vals_objectClass));
    v_machine_objectClass.push_back("computer");
    LDAPConnection *ldap = flags->ldap;
    /* No computer account found, so let's add one in the OU specified */
    if (flags->use_service_account) {
        VERBOSE("Service account not found, creating one");
        fprintf(stdout,
                "No service account for %s found, creating a new one.\n",
                flags->sAMAccountName.c_str()
            );
    } else {
        VERBOSE("Computer account not found, create one");
        fprintf(stdout,
                "No computer account for %s found, creating a new one.\n",
                flags->sAMAccountName_nodollar.c_str()
            );
    }
    flags->ad_dn = sform("cn=%s,%s",
                        flags->sAMAccountName_nodollar.c_str(),
                        flags->ldap_ou.c_str());
    VERBOSE("Account DN: %s", flags->ad_dn.c_str());
    LDAP_mod mod_attrs;

    if (flags->use_service_account) {
        mod_attrs.add("objectClass", v_user_objectClass);
    } else {
        mod_attrs.add("objectClass", v_machine_objectClass);
    }

    mod_attrs.add("cn", flags->sAMAccountName_nodollar);

    int userAcctFlags;
    if (flags->use_service_account) {
        userAcctFlags = UF_NORMAL_ACCOUNT;
    } else {
        userAcctFlags = UF_WORKSTATION_TRUST_ACCOUNT;
    }
    mod_attrs.add("userAccountControl", sform("%d", userAcctFlags));

    mod_attrs.add("sAMAccountName", flags->sAMAccountName);
    mod_attrs.add("unicodePwd", "\"" + flags->password  + "\"", true);
    ldap->add(flags->ad_dn, mod_attrs);

    /* Defaults, will attempt to reset later */
    flags->ad_supportedEncryptionTypes = DEFAULT_MS_KERB_ENCTYPES;
    flags->ad_enctypes = VALUE_OFF;
    flags->ad_userAccountControl = userAcctFlags;
    ldap_update_account(flags);
}

int ldap_delete_account(msktutil_flags *flags)
{
    std::string dn;
    int ret;
    LDAPConnection *ldap = flags->ldap;

    VERBOSE("Deleting LDAP entry of %s", flags->sAMAccountName.c_str());

    LDAPMessage *mesg = ldap_get_account_attrs(flags, "distinguishedName");

    if (ldap->count_entries(mesg) == 1) {
        mesg = ldap->first_entry(mesg);
        dn = ldap->get_one_val(mesg, "distinguishedName");
    }
    ldap_msgfree(mesg);
    if (dn.empty()) {
        fprintf(stderr,
                "Error: account for %s was not found\n",
                flags->sAMAccountName.c_str()
            );
        return -1;
    }

    /* Fetch the account's current principals before it's gone, so we
     * can purge their (now dead, unusable) entries from the local
     * keytab -- otherwise they'd sit there indefinitely and could
     * collide with a later account recreated under the same name. */
    ldap_fetch_account_principals(flags);
    remove_keytab_entries(flags, get_account_principals(flags));

    ret = ldap->del(dn);

    return ret;
}
