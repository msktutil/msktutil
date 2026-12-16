/*
 *----------------------------------------------------------------------------
 *
 * msktutil.cpp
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
#ifndef HAVE_STRTOLL
#include "strtoll.h"
#endif
#ifndef HAVE_GETOPT_LONG
#include "ya_getopt.h"
#else
#include <getopt.h>
#endif
#include <cctype>
#include <memory>
#include <algorithm>
#include <limits>

/* GLOBALS */

int g_verbose = 0;

/* Fatal error */
void error_exit( const char *text) {
    v_error_exit("error_exit: %s: %s\n", text, strerror(errno));
}

void v_error_exit(const char* format, ...) {
    va_list args;
    va_start(args, format);
    vfprintf(stderr, format, args);
    va_end(args);
    exit(1);
}

std::string sform(const char* format, ...)
{
    va_list args;
    va_start(args, format);

    char *buf;
#if !defined(HAVE_VASPRINTF)
#  ifdef HAVE_VSNPRINTF
    buf = (char *) malloc(10000);
    memset(buf, 0, 10000);
    int result =  vsnprintf(buf, 10000-1, format, args);
#  else
#   error need either vasprintf or vsnprintf
#  endif
#else
    int result = vasprintf(&buf, format, args);
#endif
    if (result < 0) {
        error_exit("vasprintf failed");
    }
    std::string outstr(buf, result);
    free(buf);
    va_end(args);
    return outstr;
}

bool ends_with(std::string const &str, std::string const &suffix)
{
    if (suffix.size() > str.size())
        return false;

    return std::equal(suffix.rbegin(), suffix.rend(), str.rbegin());
}

/* Windows' setspn and some AD tooling display/accept the "HOST"
 * service class uppercased; msktutil's own convention (and what a
 * Unix client's host-based service lookup actually requests) is
 * lowercase "host". Normalize so an SPN read back from AD, or typed
 * by an operator via --service/--remove-service, always ends up
 * compared and stored the same way msktutil itself would have
 * written it. */
std::string normalize_host_spn(std::string principal)
{
    if (principal.compare(0, 5, "HOST/") == 0) {
        principal.replace(0, 5, "host/");
    }
    return principal;
}

bool is_in_realm(std::string str, msktutil_flags *flags)
{
    std::transform(str.begin(), str.end(), str.begin(), ::tolower);
    return ends_with(str, '@' + flags->lower_realm_name);
}

time_t filetime_to_unix_time(long long filetime)
{
    long long unix_seconds = (filetime - FILETIME_EPOCH_BIAS_1601_TO_1970) /
                             FILETIME_TICKS_PER_SECOND;

#if SIZEOF_TIME_T == 4
    /* Not expected for our own values, but clamp rather than let an
     * out-of-range cast wrap -- same tradeoff MIT krb5 accepts in
     * k5_asn1_decode_generaltime() for the same underlying issue. */
    if (unix_seconds > (long long) std::numeric_limits<time_t>::max()) {
        return std::numeric_limits<time_t>::max();
    }
    if (unix_seconds < (long long) std::numeric_limits<time_t>::min()) {
        return std::numeric_limits<time_t>::min();
    }
#endif
    return (time_t) unix_seconds;
}

time_t filetime_duration_from_now(long long duration)
{
    /* Keep the addition in 64-bit space, for 32 bit time_t builds. */
    long long result = (long long) time(NULL) +
                       duration / FILETIME_TICKS_PER_SECOND;

#if SIZEOF_TIME_T == 4
    /* Same clamp as filetime_to_unix_time(), same reasoning. */
    if (result > (long long) std::numeric_limits<time_t>::max()) {
        return std::numeric_limits<time_t>::max();
    }
#endif
    return (time_t) result;
}

void remove_files_at_exit()
{
    remove_fake_krb5_conf();
    remove_ccache();
}


void catch_int(int)
{
    remove_files_at_exit();
    exit(1);
}

/* Parses <value> (a single RFC-style enctype name or alias, matched
 * case-insensitively via the Kerberos library's own name table, e.g.
 * "aes256"/"AES256-CTS") into its numeric krb5 enctype -- not to be
 * confused with the numeric AD msDs-supportedEncryptionTypes bit, see
 * ad_bit_for_enctype(). Only names for an enctype AD can actually
 * express there are accepted; anything else (an enctype the library
 * knows but AD has no bit for, or a name nothing recognizes) prints an
 * error listing the accepted names and returns -1. */
int parse_enctype(const std::string &value)
{
    /* int, not krb5_enctype: needs to hold the -1 sentinel, which
     * Heimdal's krb5_enctype (an actual enum, unlike MIT's plain int
     * typedef) can't be assigned without a cast. */
    int enctype;
    try {
        enctype = name_to_enctype(value);
    } catch (KRB5Exception &) {
        enctype = -1;
    }

    if (enctype == -1 || !ad_bit_for_enctype(static_cast<krb5_enctype>(enctype))) {
        fprintf(stderr,
                "Error: enctype %s not supported. "
                "Supported enctype strings are:\n", value.c_str()
            );
        std::vector<krb5_enctype> types = ms_kerb_enctypes();
        for (size_t i = 0; i < types.size(); i++) {
            fprintf(stderr, "  %s\n", enctype_to_name(types[i]).c_str());
        }
        return -1;
    }

    return enctype;
}

/* Parses <value> (a comma-separated list of enctype names, each as
 * accepted by parse_enctype()) into flags->supportedEncryptionTypes,
 * ORing together the AD bit for each. Returns false, without
 * modifying flags, if any name in the list fails to parse --
 * parse_enctype() will already have printed why. */
bool set_supportedEncryptionTypes(msktutil_flags *flags, const std::string &value)
{
    unsigned int bitmask = 0;
    size_t start = 0;

    while (start <= value.size()) {
        size_t comma = value.find(',', start);
        std::string token = value.substr(start, comma - start);

        int enctype = parse_enctype(token);
        if (enctype < 0) {
            return false;
        }
        bitmask |= ad_bit_for_enctype(static_cast<krb5_enctype>(enctype));

        if (comma == std::string::npos) {
            break;
        }
        start = comma + 1;
    }

    flags->enctypes = VALUE_ON;
    flags->supportedEncryptionTypes = bitmask;
    return true;
}

void do_verbose()
{
    g_verbose++; /* allow for LDAP debugging */
}


void qualify_principal_vec(std::vector<std::string> &principals,
                           msktutil_flags *flags)
{
    std::string short_hostname;
    std::string::size_type len = principals.size();

    if (!flags->use_service_account && !flags->hostname.empty()) {
        /* The short form of an unqualified principal (e.g. the default
         * "host" entry) is the account's own name -- its NetBIOS name,
         * per Microsoft's SPN definition -- not a truncated hostname;
         * matches Samba's "net ads join" (machine_name) and adcli
         * (computer_name). */
        short_hostname = flags->sAMAccountName_nodollar;
        if (flags->hostname == short_hostname)
            short_hostname = "";
    }

    for(size_t i = 0; i < len; ++i) {
        if (principals[i].find('/') != std::string::npos) {
            /* Nothing to do for principals that are already qualified */
            continue;
        }

        if (flags->use_service_account) {
            /* A service account has no host identity of its own --
             * its SPNs are opaque to msktutil, with no required
             * relationship to any hostname. There is no safe fallback
             * to qualify an unqualified one with, so require the
             * administrator to spell it out. */
            fprintf(stderr,
                    "Error: service principal %s must be fully "
                    "qualified (<service>/<host>) for a service "
                    "account.\n",
                    principals[i].c_str()
                );
            exit(1);
        }

        if (flags->hostname.empty()) {
            fprintf(stderr,
                    "Error: default hostname unspecified, "
                    "and service principal %s is missing a "
                    "hostname.\n",
                    principals[i].c_str()
                );
            exit(1);
        }

        /* Modify unqualified entry in-place by appending (full) hostname
         * and add another entry to the back of the list qualified with
         * the short hostname (if different from long hostname) */
        if (!short_hostname.empty())
            principals.push_back(principals[i] + "/" + short_hostname);
        principals[i].append("/").append(flags->hostname);
    }
}


/* Name for an auth_types value, for log messages -- so flags->auth_type
 * is never shown as a bare, meaningless number. */
static const char *auth_type_name(int auth_type)
{
    switch (auth_type) {
    case AUTH_NONE:
        return "none";
    case AUTH_FROM_SAM_KEYTAB:
        return "keytab (sAMAccountName)";
    case AUTH_FROM_SAM_UPPERCASE_KEYTAB:
        return "keytab (sAMAccountName, uppercase)";
    case AUTH_FROM_DEFAULT_MACHINE_PASSWORD:
        return "default machine password";
    case AUTH_FROM_USER_CREDS:
        return "calling user's credentials";
    case AUTH_FROM_SUPPLIED_PASSWORD:
        return "--old-account-password";
    case AUTH_FROM_SUPPLIED_EXPIRED_PASSWORD:
        return "--old-account-password (expired)";
    case AUTH_FROM_EXPLICIT_KEYTAB:
        return "keytab (--keytab-auth-as)";
    default:
        return "unknown";
    }
}

int finalize_exec(msktutil_exec *exec, msktutil_flags *flags)
{
    int ret;

    /* get_default_keytab() only resolves keytab_readname and
     * keytab_writename from flags->keytab_file -- independent of
     * realm/server resolution below, so it's safe to do this first.
     * The account-name-from-keytab scan right after it needs
     * keytab_readname resolved before it can open anything. Still
     * needed under gmsa-retrieve + --user-creds-only, even though
     * nothing authenticates via it there, so --gmsa-keytab can be
     * compared against it below. */
    get_default_keytab(flags);

    if (exec->mode == MODE_GMSA_RETRIEVE) {
        flags->gmsa_keytab_writename = "WRFILE:" + flags->gmsa_keytab_file;

        if (flags->keytab_file == flags->gmsa_keytab_file) {
            fprintf(stderr,
                    "Error: --gmsa-keytab must not be the same file as "
                    "the keytab (%s)\n",
                    flags->keytab_file.c_str()
                );
            exit(1);
        }
    }

    /* For a service account given neither --account-name nor
     * --realm, derive both atomically from the keytab's own first
     * entry, before the default-realm fallback below ever runs --
     * an explicit --account-name or --realm (either one) always
     * wins outright and skips this scan entirely, same as today. */
    if (flags->use_service_account && flags->sAMAccountName.empty() &&
        flags->realm_name.empty() &&
        (exec->mode == MODE_UPDATE || exec->mode == MODE_AUTO_UPDATE)) {
        get_account_name_from_keytab(flags);
    }

    char *temp_realm;
    if (flags->realm_name.empty()) {
        if (krb5_get_default_realm(g_context, &temp_realm)) {
            fprintf(stderr, "Error: krb5_get_default_realm failed\n");
            exit(1);
        }
        flags->realm_name = std::string(temp_realm);
#ifdef HEIMDAL
        krb5_xfree(temp_realm);
#else
        krb5_free_default_realm(g_context, temp_realm);
#endif
    }

    flags->lower_realm_name = flags->realm_name;
    for(std::string::iterator it = flags->lower_realm_name.begin();
        it != flags->lower_realm_name.end(); ++it) {
            *it = std::tolower(*it);
    }
    if (exec->mode == MODE_CLEANUP) {
        VERBOSE("cleanup mode: don't need AD server");
        flags->server = "dummy";
    } else {
        if (flags->server.empty()) {
            flags->server = get_dc_host(flags->realm_name,
                                        flags->site,
                                        flags->no_reverse_lookups);
            if (flags->server.empty()) {
                fprintf(stderr, "Error: get_dc_host failed\n");
                exit(1);
            }
        }
    }

    signal(SIGINT, catch_int);
    atexit(remove_files_at_exit);
    create_fake_krb5_conf(flags);

    if (exec->mode == MODE_CLEANUP) {
        VERBOSE("cleanup mode: nothing more to do");
        return (0);
    }

    if (exec->mode == MODE_PRECREATE && flags->hostname.empty()) {
        /* Don't set a default hostname if none provided in pre-create
         * mode. */
        if (flags->sAMAccountName.empty()) {
            fprintf(stderr,
                    "Error: You must supply either --computer-name "
                    "or --hostname when using pre-create mode.\n"
                );
            exit(1);
        }
    } else if (flags->hostname.empty() && !flags->use_service_account &&
              !(exec->mode == MODE_GMSA_RETRIEVE &&
                flags->user_creds_only)) {
        /* Canonicalize the hostname if need be. A service account has
         * no host identity of its own and --hostname is rejected for
         * it above, so flags->hostname has no use left for one.
         * gmsa-retrieve's local identity is the same, but only once
         * --user-creds-only also rules out find_working_creds()'s
         * keytab-principal-selection path, the only other consumer of
         * the sAMAccountName default this hostname otherwise feeds. */
        flags->hostname = get_default_hostname(flags->no_canonical_name);
    }

    if (!flags->hostname.empty()) {
        VERBOSE("Host FQDN: %s", flags->hostname.c_str());
    }

    /* Determine the sAMAccountName, if not set. gmsa-retrieve under
     * --user-creds-only needs none of this: execute()'s
     * MODE_GMSA_RETRIEVE branch overwrites flags->sAMAccountName (and
     * only that field) unconditionally from flags->gmsa_name, without
     * ever reading whatever was here first, so it's safe to leave it
     * (and its _nodollar/_uppercase derivatives) untouched -- and
     * simpler than threading a throwaway placeholder through several
     * more derivations that don't matter either. */
    if (!(exec->mode == MODE_GMSA_RETRIEVE && flags->user_creds_only)) {
        if (flags->sAMAccountName.empty()) {
            if (flags->use_service_account) {
                if (exec->mode == MODE_UPDATE ||
                    exec->mode == MODE_AUTO_UPDATE) {
                    fprintf(stderr,
                            "Error: You must supply --account-name when "
                            "using --use-service-account, unless both it "
                            "and --realm are omitted and an existing, "
                            "readable keytab is given to determine them "
                            "from.\n"
                        );
                } else {
                    fprintf(stderr,
                            "Error: You must supply --account-name "
                            "when using --use-service-account.\n"
                        );
                }
                exit(1);
            } else {
                flags->sAMAccountName = get_default_samaccountname(flags)  + "$";
            }
        }

        /* Determine sAMAccountName_nodollar */
        flags->sAMAccountName_nodollar = flags->sAMAccountName;
        if (flags->sAMAccountName_nodollar[
                flags->sAMAccountName_nodollar.size()-1] == '$') {
            flags->sAMAccountName_nodollar.erase(
                flags->sAMAccountName_nodollar.size()-1);
        }

        /* Add a "$" to machine accounts */
        if ((!flags->use_service_account)
            && (flags->sAMAccountName[flags->sAMAccountName.size()-1] != '$')) {
            flags->sAMAccountName += "$";
        }

        /* Determine uppercase version of sAMAccountName */
        flags->sAMAccountName_uppercase = flags->sAMAccountName;
        for (std::string::size_type i=0;
             i<flags->sAMAccountName_uppercase.length();
             ++i) {
            flags->sAMAccountName_uppercase[i]
                = toupper(flags->sAMAccountName_uppercase[i]);
        }

        /* The sAMAccountName will cause win 9x, NT problems if longer
         * than MAX_SAM_ACCOUNT_LEN characters */
        if (flags->sAMAccountName.length() > MAX_SAM_ACCOUNT_LEN) {
            fprintf(stderr,
                    "Error: The sAMAccountName %s for this host is longer "
                    "than the maximum of MAX_SAM_ACCOUNT_LEN characters\n",
                    flags->sAMAccountName.c_str()
                );
            fprintf(stderr,
                    "Error: You can specify a shorter name using "
                    "--computer-name\n"
                );
            exit(1);
        }
        VERBOSE("sAMAccountName: %s", flags->sAMAccountName.c_str());
    }

    if (exec->mode == MODE_CREATE && !flags->use_service_account
        && exec->add_principals.empty()) {
        exec->add_principals.push_back("host");
    }

    /* Qualify entries in the principals list */
    qualify_principal_vec(exec->add_principals, flags);
    qualify_principal_vec(exec->remove_principals, flags);

    /* Now, try to get Kerberos credentials in order to connect to
     * LDAP. */
    flags->auth_type = find_working_creds(flags);
    if (flags->auth_type == AUTH_NONE) {
        if (flags->use_service_account) {
            fprintf(stderr,
                    "Error: Could not find any credentials to authenticate "
                    "with. Neither keytab\nnor calling user's tickets "
                    "worked. Try \"kinit\"ing yourself some tickets with\n"
                    "permission to manage this service account, or supply "
                    "its current password\nwith --old-account-password.\n"
                );
        } else {
            fprintf(stderr,
                    "Error: Could not find any credentials to authenticate "
                    "with. Neither keytab,\ndefault machine password, nor "
                    "calling user's tickets worked. Try\n\"kinit\"ing "
                    "yourself some tickets with permission to create "
                    "computer\nobjects, or pre-creating the computer object "
                    "in AD and selecting\n'reset account'.\n"
                );
        }
        exit(1);
    }

    /* If we didn't get Kerberos credentials because the old password
     * has expired we need to change it now */
    if (flags->auth_type == AUTH_FROM_SUPPLIED_EXPIRED_PASSWORD) {
        VERBOSE("Account password expired, changing it now...");
        ret = set_password(flags);
        if (ret) {
            fprintf(stderr, "Error: failed to change password\n");
            exit(1);
        }
        if (!get_creds(flags)) {
            fprintf(stderr, "Error: failed to get Kerberos credentials\n");
            exit(1);
        }
    }

    VERBOSE("Authenticated using %s", auth_type_name(flags->auth_type));

    flags->ldap = new LDAPConnection(flags->server,
                                     flags->sasl_mechanisms,
                                     flags->no_reverse_lookups);

    if (!flags->ldap->is_connected()) {
        fprintf(stderr, "Error: LDAP connection failed\n");
        /* Print a hint as to the likely cause: */
        if (flags->auth_type == AUTH_FROM_USER_CREDS) {
            fprintf(stderr, "--> Is your Kerberos ticket expired? "
                    "You might try re-\"kinit\"ing.\n"
                );
        }
        if (flags->no_reverse_lookups == false) {
            fprintf(stderr, "--> Is DNS configured correctly? ");
            fprintf(stderr, "You might try options \"--server\" "
                    "and \"--no-reverse-lookups\".\n"
                );
        }
        exit(1);
    }
    ldap_get_base_dn(flags);

    /* --os-name/--os-version given with no value: auto-derive now.
     * Already validated in main() (machine account, --user-creds-only)
     * before execute()/finalize_exec() is ever reached. */
    if ((flags->set_os_name && flags->os_name.empty()) ||
        (flags->set_os_version && flags->os_version.empty())) {
        std::string name, version;
        get_default_os_info(name, version);
        if (flags->set_os_name && flags->os_name.empty()) {
            flags->os_name = name;
        }
        if (flags->set_os_version && flags->os_version.empty()) {
            flags->os_version = version;
        }
    }

    return 0;
}


int add_and_remove_principals(msktutil_exec *exec)
{
    int ret = 0;

    std::vector<std::string> &cur_princs(Globals::flags()->ad_principals);

    for (size_t i = 0; i < exec->add_principals.size(); ++i) {
        std::string principal = exec->add_principals[i];
        if (std::find(cur_princs.begin(),
                      cur_princs.end(),
                      principal) == cur_princs.end()) {
            /* Not already in the list, so add it. */
            int loc_ret = ldap_add_principal(principal, Globals::flags());
            if (loc_ret) {
                fprintf(stderr, "Error: ldap_add_principal failed\n");
                ret = 1;
                continue;
            }
        }
    }

    for (size_t i = 0; i < exec->remove_principals.size(); ++i) {
        std::string principal = exec->remove_principals[i];
        if (std::find(cur_princs.begin(), cur_princs.end(), principal)
            != cur_princs.end()) {
            int loc_ret = ldap_remove_principal(principal, Globals::flags());
            if (loc_ret) {
                fprintf(stderr, "Error: ldap_remove_principal failed\n");
                ret = 1;
                continue;
            }
        } else {
            fprintf(stderr,
                    "Error: principal %s cannot be removed, was not in "
                    "servicePrincipalName.\n",
                    principal.c_str()
                );
            for (size_t i = 0; i < cur_princs.size(); ++i)
                fprintf(stderr, "  %s\n", cur_princs[i].c_str());
            ret = 1;
        }
    }
    return ret;
}


/* The enctype names (plus any alias) this build actually supports --
 * i.e. exactly what parse_enctype() will accept -- each already
 * wrapped to <width> characters and indented by <indent> spaces on
 * every line but the first, ready to print as part of --help's
 * --remove-enctype description. Built dynamically because a static
 * list risks naming an enctype the linked Kerberos library doesn't
 * actually declare (e.g. the AES-SHA2 types on an older MIT krb5). */
std::string supported_enctype_names(size_t indent, size_t width)
{
    std::string result;
    size_t line_len = 0;
    std::vector<krb5_enctype> types = ms_kerb_enctypes();
    for (size_t i = 0; i < types.size(); i++) {
        std::string name = enctype_to_name(types[i]);
        std::string alias = enctype_alias(types[i]);
        std::string item = alias.empty() ? name : (name + " (" + alias + ")");
        if (i > 0) {
            item = ", " + item;
        }
        if (line_len > 0 && line_len + item.size() > width) {
            result += "\n" + std::string(indent, ' ');
            line_len = 0;
            /* drop the leading ", " now that it starts a fresh line */
            item = item.substr(2);
        }
        result += item;
        line_len += item.size();
    }
    return result;
}

void do_help()
{
    fprintf(stdout, "Usage: %s [MODE] [OPTIONS]\n", PACKAGE_NAME);
    fprintf(stdout, "\n");
    fprintf(stdout, "Modes: \n");
    fprintf(stdout, "\n");
    fprintf(stdout, "  create                 Creates a keytab for the current host or a given service account.\n");
    fprintf(stdout, "                         (same as update -s host).\n");
    fprintf(stdout, "\n");
    fprintf(stdout, "  update                 Updates the keytab for the current host or service account. This\n");
    fprintf(stdout, "                         changes the account's password and updates the keytab with entries\n");
    fprintf(stdout, "                         for all principals in servicePrincipalName and userPrincipalName.\n");
    fprintf(stdout, "                         It also updates LDAP attributes for msDS-supportedEncryptionTypes,\n");
    fprintf(stdout, "                         dNSHostName, and applies other options you specify.\n");
    fprintf(stdout, "\n");
    fprintf(stdout, "  auto-update            Same as update, but only if keytab fails to authenticate, or\n");
    fprintf(stdout, "                         the last password change was more than 30 days ago\n");
    fprintf(stdout, "                         (see --auto-update-interval). Useful to run from a daily cron job.\n");
    fprintf(stdout, "\n");
    fprintf(stdout, "  gmsa-retrieve          Retrieves a group-managed service account's (gMSA) current\n");
    fprintf(stdout, "                         password from Active Directory and writes its derived\n");
    fprintf(stdout, "                         Kerberos keys to a separate keytab (--gmsa-keytab). Only\n");
    fprintf(stdout, "                         reads the account in AD, never modifies it. Requires\n");
    fprintf(stdout, "                         --gmsa-name and --gmsa-keytab.\n");
    fprintf(stdout, "\n");
    fprintf(stdout, "  pre-create             Pre-create a machine account for the given host with\n");
    fprintf(stdout, "                         default password, but do not update local keytab.\n");
    fprintf(stdout, "                         Requires -h or --computer-name argument.\n");
    fprintf(stdout, "                         Implies --user-creds-only, since pre-creating an\n");
    fprintf(stdout, "                         account generally requires administrator\n");
    fprintf(stdout, "                         credentials.\n");
    fprintf(stdout, "\n");
    fprintf(stdout, "  flush                  Resets the current machine or service account's keytab and\n");
    fprintf(stdout, "                         servicePrincipalName in AD back to the default: sAMAccountName,\n");
    fprintf(stdout, "                         and, for a machine account, its default host/ SPNs.\n");
    fprintf(stdout, "                         userPrincipalName, if set, is left untouched.\n");
    fprintf(stdout, "\n");
    fprintf(stdout, "  delete                 Deletes the host or service account from Active Directory.\n");
    fprintf(stdout, "\n");
    fprintf(stdout, "  reset                  Resets the current machine account's password to the default.\n");
    fprintf(stdout, "\n");
    fprintf(stdout, "  cleanup                Deletes entries from the keytab that are no longer needed.\n");
    fprintf(stdout, "\n");
    fprintf(stdout, "Common options: \n");
    fprintf(stdout, "  --help                 Displays this message.\n");
    fprintf(stdout, "  -v, --version          Display the current version.\n");
    fprintf(stdout, "  --verbose              Enable verbose messages.\n");
    fprintf(stdout, "                         More then once to get LDAP debugging.\n");
    fprintf(stdout, "\n");
    fprintf(stdout, "Connection/setup options: \n");
    fprintf(stdout, "  -b, --base <base ou>   Sets the LDAP base OU to use when creating an account.\n");
    fprintf(stdout, "                         The default is read from AD (often CN=computers).\n");
    fprintf(stdout, "  --computer-name <name>, --account-name <name>\n");
    fprintf(stdout, "                         Sets the computer account name or service account name\n");
    fprintf(stdout, "                         to <name>. For update/auto-update with\n");
    fprintf(stdout, "                         --use-service-account, if omitted together with --realm,\n");
    fprintf(stdout, "                         both are determined from the keytab's own first entry.\n");
    fprintf(stdout, "  --old-account-password <password|->\n");
    fprintf(stdout, "                         Use supplied computer account password or service\n");
    fprintf(stdout, "                         account password for authentication. Use \"-\" to be\n");
    fprintf(stdout, "                         prompted (or, if stdin isn't a terminal, read a line\n");
    fprintf(stdout, "                         from stdin) instead of passing it on the command line,\n");
    fprintf(stdout, "                         where other users could read it.\n");
    fprintf(stdout, "  -h, --hostname <fqdn>  Use <fqdn> as current hostname, used verbatim.\n");
    fprintf(stdout, "                         Only valid for a machine account; a service\n");
    fprintf(stdout, "                         account has no host identity of its own.\n");
    fprintf(stdout, "  --password <new_password|->\n");
    fprintf(stdout, "                         Specify the new account password instead of generating\n");
    fprintf(stdout, "                         a random one. Consider the password policy settings when\n");
    fprintf(stdout, "                         defining the string. Use \"-\" to be prompted (or, if\n");
    fprintf(stdout, "                         stdin isn't a terminal, read a line from stdin) instead\n");
    fprintf(stdout, "                         of passing it on the command line, where other users\n");
    fprintf(stdout, "                         could read it. If both this and --old-account-password\n");
    fprintf(stdout, "                         use \"-\", the old password is read first.\n");
    fprintf(stdout, "  --dont-change-password Do not create a new password. Try to use existing keys\n");
    fprintf(stdout, "                         when performing keytab updates (update and create mode only).\n");
    fprintf(stdout, "  -k, --keytab <file>    Use <file> for the keytab (both read and write).\n");
    fprintf(stdout, "  --keytab-auth-as <name>\n");
    fprintf(stdout, "                         First try to authenticate to AD as principal <name>, using\n");
    fprintf(stdout, "                         creds from the keytab, instead of using the account name\n");
    fprintf(stdout, "                         principal. <name> must be a client-capable principal (e.g.\n");
    fprintf(stdout, "                         a userPrincipalName); AD never accepts a\n");
    fprintf(stdout, "                         servicePrincipalName as a client principal.\n");
    fprintf(stdout, "  --server <address>     Use a specific domain controller instead of looking\n");
    fprintf(stdout, "                         up in DNS based upon realm.\n");
    fprintf(stdout, "  --server-behind-nat    Ignore server IP validation error caused by NAT.\n");
    fprintf(stdout, "  --realm <realm>        Use a specific Kerberos realm instead of using\n");
    fprintf(stdout, "                         default_realm from krb5.conf.\n");
    fprintf(stdout, "  --site <site>          Find and use domain controller in specific AD site.\n");
    fprintf(stdout, "                         This option is ignored if option --server is used.\n");
    fprintf(stdout, "  -N, --no-reverse-lookups\n");
    fprintf(stdout, "                         Don't reverse-lookup the domain controller.\n");
    fprintf(stdout, "  -n, --no-canonical-name\n");
    fprintf(stdout, "                         Do not attempt to canonicalize hostname while\n");
    fprintf(stdout, "                         creating Kerberos principal(s).\n");
    fprintf(stdout, "  --user-creds-only      Don't attempt to authenticate with the account's\n");
    fprintf(stdout, "                         own keytab or default password: only use the\n");
    fprintf(stdout, "                         calling user's credentials (from e.g. kinit).\n");
    fprintf(stdout, "  --auto-update-interval <days>\n");
    fprintf(stdout, "                         Number of <days> when auto-update will change the\n");
    fprintf(stdout, "                         account password. Defaults to 30 days.\n");
    fprintf(stdout, "  -m, --sasl-mechanisms <mechanisms list>\n");
    fprintf(stdout, "                         Candidate SASL mechanisms to use when performing\n");
    fprintf(stdout, "                         the LDAP bind. Defaults to \"GSS-SPNEGO GSSAPI\".\n");
    fprintf(stdout, "\n");
    fprintf(stdout, "Object type/attribute-setting options:\n");
    fprintf(stdout, "  --use-service-account  Create and maintain service account instead of\n");
    fprintf(stdout, "                         machine account.\n");
    fprintf(stdout, "  --enable               Enable the account. Generally requires\n");
    fprintf(stdout, "                         administrator credentials. Mutually exclusive\n");
    fprintf(stdout, "                         with --disable.\n");
    fprintf(stdout, "  --disable              Disable the account. Generally requires\n");
    fprintf(stdout, "                         administrator credentials. Mutually exclusive\n");
    fprintf(stdout, "                         with --enable.\n");
    fprintf(stdout, "  --delegation           Set the account to be trusted for delegation.\n");
    fprintf(stdout, "                         Generally requires administrator credentials.\n");
    fprintf(stdout, "  --disable-delegation   Set the account to not be trusted for\n");
    fprintf(stdout, "                         delegation. Generally requires administrator\n");
    fprintf(stdout, "                         credentials.\n");
    fprintf(stdout, "  --description <text>   Sets the description field on the account.\n");
    fprintf(stdout, "                         Generally requires administrator credentials.\n");
    fprintf(stdout, "  --os-name[=<name>]\n");
    fprintf(stdout, "                         Sets the operatingSystem attribute to <name>, or\n");
    fprintf(stdout, "                         to the local OS's name if omitted (read from\n");
    fprintf(stdout, "                         /etc/os-release if present, else uname(2)). Only\n");
    fprintf(stdout, "                         valid for a machine account, and only valid\n");
    fprintf(stdout, "                         together with --user-creds-only: a machine\n");
    fprintf(stdout, "                         account's own credentials can never write this\n");
    fprintf(stdout, "                         attribute. Only valid with create, update,\n");
    fprintf(stdout, "                         auto-update, or pre-create mode.\n");
    fprintf(stdout, "  --os-version[=<version>]\n");
    fprintf(stdout, "                         Sets operatingSystemVersion; same rules as\n");
    fprintf(stdout, "                         --os-name.\n");
    fprintf(stdout, "  --dont-expire-password Disables password expiration for the account.\n");
    fprintf(stdout, "                         Generally requires administrator credentials.\n");
    fprintf(stdout, "  --dont-update-dnshostname\n");
    fprintf(stdout, "                         Do not update dNSHostName attribute.\n");
    fprintf(stdout, "  --do-expire-password   Undisables (puts back to default) password expiration.\n");
    fprintf(stdout, "                         Generally requires administrator credentials.\n");
    fprintf(stdout, "  --enctypes <enctype>[,<enctype>...]\n");
    fprintf(stdout, "                         Sets msDs-supportedEncryptionTypes to the given,\n");
    fprintf(stdout, "                         comma-separated list of enctypes (case-insensitive).\n");
    fprintf(stdout, "                         Rejected if it includes an enctype not supported\n");
    fprintf(stdout, "                         by the local Kerberos library. See --remove-enctype\n");
    fprintf(stdout, "                         below for the list of supported enctype strings.\n");
    fprintf(stdout, "  --allow-weak-crypto    Enables the usage of DES keys for authentication.\n");
    fprintf(stdout, "  --no-pac               Sets the service principal to not include a PAC.\n");
    fprintf(stdout, "                         Generally requires administrator credentials.\n");
    fprintf(stdout, "  --disable-no-pac       Sets the service principal to include a PAC.\n");
    fprintf(stdout, "                         Generally requires administrator credentials.\n");
    fprintf(stdout, "  -s, --service <name>   Adds the service <name>. The service is of the form\n");
    fprintf(stdout, "                         <service>/<hostname>. For a machine account, if the\n");
    fprintf(stdout, "                         hostname is omitted, assumes current hostname, and\n");
    fprintf(stdout, "                         adds the short and the full hostname. A service\n");
    fprintf(stdout, "                         account has no host identity of its own, so <name>\n");
    fprintf(stdout, "                         must always be fully qualified for one.\n");
    fprintf(stdout, "                         Default for machine accounts, if not given: host/.\n");
    fprintf(stdout, "                         Default for service accounts: None.\n");
    fprintf(stdout, "  --remove-service <name> Same, but removes instead of adds.\n");
    fprintf(stdout, "  --remove-unknown       Removes keytab entries for principals no longer\n");
    fprintf(stdout, "                         known to this account in AD, e.g. a service\n");
    fprintf(stdout, "                         principal removed outside of msktutil. Only valid\n");
    fprintf(stdout, "                         with create, update, or auto-update mode.\n");
    fprintf(stdout, "  --upn <principal>      Set the userPrincipalName attribute to <principal>.\n");
    fprintf(stdout, "                         If no realm is given, the default realm is appended.\n");
    fprintf(stdout, "                         Only valid together with --use-service-account.\n");
    fprintf(stdout, "                         Generally requires administrator credentials.\n");
    fprintf(stdout, "  --set-samba-secret     Use the net changesecretpw command to locally set the\n");
    fprintf(stdout, "                         machine account password in samba's secrets.tdb.\n");
    fprintf(stdout, "                         $PATH need to include Samba's net command.\n");
    fprintf(stdout, "  --use-samba-cmd <command> Use the supplied command instead of samba\n");
    fprintf(stdout, "                         net changesecretpw.\n");
    fprintf(stdout, "  --check-replication    Wait until password change is reflected in LDAP.\n");
    fprintf(stdout, "\n");
    fprintf(stdout, "Cleanup options:\n");
    fprintf(stdout, "  --remove-old <number>  Removes entries older than <number> days.\n");
    fprintf(stdout, "  --remove-enctype <enctype>\n");
    fprintf(stdout, "                         Removes entries with given <enctype> (case-insensitive).\n");
    fprintf(stdout, "                         Supported enctype strings on this build are:\n");
    fprintf(stdout, "                         %s\n", supported_enctype_names(25, 50).c_str());
    fprintf(stdout, "\n");
    fprintf(stdout, "gmsa-retrieve options:\n");
    fprintf(stdout, "  --gmsa-name <name>     The gMSA to retrieve.\n");
    fprintf(stdout, "                         Required.\n");
    fprintf(stdout, "  --gmsa-keytab <file>   Write the gMSA's derived Kerberos keys to <file>,\n");
    fprintf(stdout, "                         separate from -k/--keytab, which is only used here\n");
    fprintf(stdout, "                         to authenticate to AD. Required.\n");
}


void do_version()
{
    fprintf(stdout, "%s version %s\n", PACKAGE_NAME, PACKAGE_VERSION);
}


static int wait_for_new_kvno(msktutil_flags *flags)
{
    if (!flags->check_replication) {
        return 0;
    }

    if (flags->auth_type == AUTH_FROM_SUPPLIED_EXPIRED_PASSWORD) {
        VERBOSE("Warning: authenticated with expired password -- "
                "no way to verify the password change in LDAP.");
        return 0;
    }

    VERBOSE("Checking new kvno via LDAP");

    /* Loop and wait for the account and password set to replicate */
    for (int this_time = 0; ; this_time += 5) {
        krb5_kvno current_kvno = ldap_get_kvno(flags);
        if (current_kvno == flags->kvno) {
            return 0;
        }

        fprintf(stdout,
                "Waiting for account replication (%d seconds past)\n",
                this_time);
        sleep(5);
    }
}


int execute(msktutil_exec *exec, msktutil_flags *flags)
{
    int ret = 0;
    if (flags->password_from_cmdline) {
        VERBOSE("Using password from command line");
    } else if (flags->dont_change_password) {
        VERBOSE("Skipping creation of new password");
        flags->password = flags->old_account_password;
    } else if (exec->mode == MODE_CLEANUP) {
        VERBOSE("cleanup mode: don't need a new password");
    } else if (exec->mode == MODE_DELETE) {
        VERBOSE("delete mode: don't need a new password");
    } else if (exec->mode == MODE_GMSA_RETRIEVE) {
        VERBOSE("gmsa-retrieve mode: never changes our own password");
    } else {
        /* Generate a random password and store it. */
        ret = generate_new_password(flags);
        if (ret) {
            fprintf(stderr, "Error: generate_new_password failed\n");
            return ret;
        }
    }
    ret = finalize_exec(exec, flags);

    if (ret) {
        fprintf(stderr, "Error: finalize_exec failed\n");
        exit(ret);
    }
    if (exec->mode == MODE_FLUSH) {
        if (flags->use_service_account) {
            fprintf(stdout,
                    "Flushing all entries for service account %s from keytab %s\n",
                    flags->sAMAccountName.c_str(),
                    flags->keytab_writename.c_str());
        } else {
            fprintf(stdout,
                    "Flushing all entries for %s from keytab %s\n",
                    flags->hostname.c_str(),
                    flags->keytab_writename.c_str());
        }
        ldap_fetch_account_principals(flags);
        ret = flush_keytab(flags);
        return ret;
    } else if (exec->mode == MODE_DELETE) {
        ret = ldap_delete_account(flags);
        return ret;
    } else if (exec->mode == MODE_CREATE ||
               exec->mode == MODE_UPDATE ||
               exec->mode == MODE_AUTO_UPDATE) {
        if (exec->mode == MODE_AUTO_UPDATE) {
            if (flags->auth_type == AUTH_FROM_SAM_KEYTAB ||
                flags->auth_type == AUTH_FROM_SAM_UPPERCASE_KEYTAB ||
                flags->auth_type == AUTH_FROM_EXPLICIT_KEYTAB) {
                time_t unix_timestamp = ldap_get_pwdLastSet(flags);
                time_t current_unix_time = time(NULL);
                long long days_since_password_change = (current_unix_time -
                                                        unix_timestamp) / 86400;
                VERBOSE("Password last set %lld days ago.",
                        days_since_password_change);
                if (days_since_password_change < flags->auto_update_interval) {
                    VERBOSE("Exiting because password was changed recently.");
                    return 0;
                }
            }
        }

        /* Check if computer account exists, update if so, create if
         * not. */
        if (! ldap_read_account(flags)) {
            if (flags->password.empty()) {
                fprintf(stderr,
                        "Error: A new AD account needs to be created "
                        "but there is no password.");
                if (flags->dont_change_password) {
                    fprintf(stderr,
                            " Please provide a password with "
                            "--old-account-password <password|->");
                }
                fprintf(stderr, "\n");
                exit(1);
            } else {
                ldap_create_account(flags);
                flags->kvno = ldap_get_kvno(flags);
            }

        } else {
            ldap_update_account(flags);

            /* ldap_read_account() above already read the kvno AD
             * has _before_ the password change; increment it. */
            flags->kvno = flags->ad_kvno;
            if ((flags->auth_type != AUTH_FROM_SUPPLIED_EXPIRED_PASSWORD) &&
                (!flags->dont_change_password)) {
                flags->kvno++;
            }

            if ((flags->auth_type != AUTH_FROM_SUPPLIED_EXPIRED_PASSWORD) &&
                (!flags->dont_change_password)) {
                /* Set the password. */
                ret = set_password(flags);
                if (ret) {
                    fprintf(stderr, "Error: set_password failed\n");
                    if (flags->use_service_account) {
                        fprintf(stderr,
                                "Hint: Does your password policy allow to "
                                "change %s's password?\n",
                                flags->sAMAccountName.c_str()
                            );
                        fprintf(stderr, "      For example, there could be a "
                                "\"Minimum password age\" policy preventing\n"
                            );
                        fprintf(stderr, "      passwords from being changed "
                                "too frequently. If so, you can reset the\n"
                            );
                        fprintf(stderr, "      password instead of changing "
                                "it using the --user-creds-only option.\n"
                            );
                        fprintf(stderr, "      Be aware that you need a "
                                "ticket of a user with administrative "
                                "privileges\n"
                            );
                        fprintf(stderr, "      for that.\n");
                    }
                    return ret;
                }
            }
        }

        /* Add and remove principals to servicePrincipalName in LDAP.*/
        add_and_remove_principals(exec);

        remove_keytab_entries(flags, exec->remove_principals);

        if (flags->remove_unknown) {
            remove_unknown_keytab_entries(flags);
        }

        /* update keytab */
        if (flags->use_service_account) {
            VERBOSE("Updating all entries for service account %s in keytab %s",
                    flags->sAMAccountName.c_str(),
                    flags->keytab_writename.c_str());
        } else {
            VERBOSE("Updating all entries for computer account %s in keytab %s",
                    flags->sAMAccountName.c_str(),
                    flags->keytab_writename.c_str());
        }
        update_keytab(flags);

        add_keytab_entries(flags);

        wait_for_new_kvno(flags);
        return ret;
    } else if (exec->mode == MODE_PRECREATE) {
        /* pre-create mode will only work for machine accounts: the
         * default password it sets follows AD's machine-account
         * convention (strip trailing $, truncate, lowercase), which
         * has no meaning for a service account's password. */
        if (flags->use_service_account) {
            fprintf(stderr, "Error: \"pre-create\" mode and "
                            "\"--use-service-account\" are "
                            "mutually exclusive\n");
            return 1;
        }

        /* Change account password to default value: */
        flags->password = create_default_machine_password(
            flags->sAMAccountName);
        /* Check if computer account exists, update if so, create if
         * not. */
        if (! ldap_read_account(flags)) {
            ldap_create_account(flags);
        } else {
            ldap_update_account(flags);
        }

        /* Set the password. */
        ret = set_password(flags);
        if (ret) {
            fprintf(stderr, "Error: set_password failed\n");
            return ret;
        }

        /* And add and remove principals to servicePrincipalName in
         * LDAP. */
        add_and_remove_principals(exec);
        wait_for_new_kvno(flags);
        return ret;
    } else if (exec->mode == MODE_RESET) {
        /* reset mode will only work for machine accounts:*/
        if (flags->use_service_account) {
            fprintf(stderr, "Error: \"reset\" mode and "
                            "\"--use-service-account\" are "
                            "mutually exclusive\n");
            return 1;
        }

        /* Change account password to default value: */
        flags->password = create_default_machine_password(
            flags->sAMAccountName);

        /* Check if computer account exists; error if not. reset only
         * ever changes the password, so there's nothing to reconcile
         * here even when it does. */
        if (!ldap_read_account(flags)) {
            fprintf(stderr, "Error: The account %s does "
                            "not exist and cannot be "
                            "reset\n", flags->sAMAccountName.c_str());
            return 1;
        }

        /* Set the password. */
        ret = set_password(flags);
        if (ret) {
            fprintf(stderr, "Error: set_password failed\n");
            return ret;
        }
        wait_for_new_kvno(flags);
        return ret;
    } else if (exec->mode == MODE_CLEANUP) {
        fprintf(stdout, "Cleaning keytab: %s\n",
                flags->keytab_writename.c_str());
        cleanup_keytab(flags);
        return 0;
    } else if (exec->mode == MODE_GMSA_RETRIEVE) {
        flags->use_gmsa = true;

        /* Takes over sAMAccountName for the rest of this run; mirrors
         * finalize_exec()'s own sAMAccountName_nodollar/"$" handling
         * for a machine account, which a gMSA follows too. */
        flags->sAMAccountName = flags->gmsa_name;

        /* Determine sAMAccountName_nodollar */
        flags->sAMAccountName_nodollar = flags->sAMAccountName;
        if (flags->sAMAccountName_nodollar[
                flags->sAMAccountName_nodollar.size()-1] == '$') {
            flags->sAMAccountName_nodollar.erase(
                flags->sAMAccountName_nodollar.size()-1);
        }

        /* Add a "$" to the gMSA's name, same as a machine account */
        if (flags->sAMAccountName[flags->sAMAccountName.size()-1] != '$') {
            flags->sAMAccountName += "$";
        }

        /* msDS-ManagedPassword and msDS-KeyVersionNumber are both
         * constructed on read, and can each refresh at a slightly
         * different moment across a rotation boundary: the combined
         * read below can return a kvno that doesn't actually match
         * the blob it came with. A dedicated re-read of just the kvno
         * usually -- but not always -- lands after both have
         * settled; retry the whole pairing from scratch whenever the
         * re-read disagrees with what the combined read reported,
         * rather than trusting a possibly-mismatched pair. Bounded,
         * fixed-delay retry, matching wait_for_new_kvno()'s existing
         * precedent for the same kind of "wait for AD to settle"
         * problem. */
        const int kvno_pairing_max_attempts = 5;
        int attempt;
        for (attempt = 1; attempt <= kvno_pairing_max_attempts; ++attempt) {
            if (!ldap_read_account(flags)) {
                fprintf(stderr, "Error: The account %s does "
                                "not exist and cannot be "
                                "retrieved\n", flags->sAMAccountName.c_str());
                return 1;
            }

            krb5_kvno combined_kvno = flags->ad_kvno;
            flags->ad_kvno = ldap_get_kvno(flags);

            if (flags->ad_kvno == combined_kvno)
                break;

            VERBOSE("kvno changed between the combined read (%d) and "
                    "the re-read (%d) -- retrying (attempt %d/%d)",
                    combined_kvno, flags->ad_kvno, attempt,
                    kvno_pairing_max_attempts);
            sleep(5);
        }

        if (attempt > kvno_pairing_max_attempts) {
            fprintf(stderr, "Error: msDS-ManagedPassword and "
                            "msDS-KeyVersionNumber for %s did not "
                            "settle on a consistent pairing after %d "
                            "attempts; skipping this run\n",
                            flags->sAMAccountName.c_str(),
                            kvno_pairing_max_attempts);
            return 1;
        }

        if (flags->ad_managed_password_blob.empty()) {
            fprintf(stderr, "Error: Unable to retrieve msDS-ManagedPassword "
                            "for %s\n", flags->sAMAccountName.c_str());
            fprintf(stderr, "       --> Is it actually a group-managed "
                            "service account?\n");
            fprintf(stderr, "       --> Do you have enough privileges?\n");
            return 1;
        }

        ManagedPassword managed_password =
            parse_managed_password(flags->ad_managed_password_blob);

        if (managed_password.previous_password.empty()) {
            VERBOSE("Received the current password for the "
                    "group-managed service account");
        } else {
            VERBOSE("Received the current and previous password for "
                    "the group-managed service account");
        }

        char buf[32];
        strftime(buf, sizeof(buf), "%F %T",
                localtime(&managed_password.query_password_valid_until));
        VERBOSE("Current password valid for querying until %s", buf);

        strftime(buf, sizeof(buf), "%F %T",
                localtime(&managed_password.unchanged_password_valid_until));
        VERBOSE("Current password guaranteed unchanged until %s", buf);

        VERBOSE("Updating all entries for group-managed service account "
                "%s in keytab %s",
                flags->sAMAccountName.c_str(),
                flags->gmsa_keytab_writename.c_str());
        update_gmsa_keytab(flags, managed_password);
        return 0;
    }

    return 0;
}


void msktutil_exec::set_mode(msktutil_mode mode) {
    if (this->mode != MODE_NONE) {
        fprintf(stderr, "Error: Only one mode argument may be provided.\n");
        fprintf(stderr, "\nFor help, try running %s --help\n\n", PACKAGE_NAME);
        exit(1);
    }
    this->mode = mode;
}

/* Long-only options (no short form) need a val outside any real
 * char range so they can't collide with one -- getopt_long()
 * returns this value in optc when one of these is matched. */
enum {
    OPT_HELP = 256,
    OPT_REMOVE_SERVICE,
    OPT_REMOVE_UNKNOWN,
    OPT_OLD_ACCOUNT_PASSWORD,
    OPT_PASSWORD,
    OPT_DONT_CHANGE_PASSWORD,
    OPT_SITE,
    OPT_ENCTYPES,
    OPT_ALLOW_WEAK_CRYPTO,
    OPT_ENABLE,
    OPT_DISABLE,
    OPT_NO_PAC,
    OPT_DISABLE_NO_PAC,
    OPT_USE_SERVICE_ACCOUNT,
    OPT_DELEGATION,
    OPT_DISABLE_DELEGATION,
    OPT_DONT_EXPIRE_PASSWORD,
    OPT_DONT_UPDATE_DNSHOSTNAME,
    OPT_DO_EXPIRE_PASSWORD,
    OPT_COMPUTER_NAME,
    OPT_UPN,
    OPT_DESCRIPTION,
    OPT_OS_NAME,
    OPT_OS_VERSION,
    OPT_SERVER,
    OPT_SERVER_BEHIND_NAT,
    OPT_REALM,
    OPT_SET_SAMBA_SECRET,
    OPT_USE_SAMBA_CMD,
    OPT_USER_CREDS_ONLY,
    OPT_KEYTAB_AUTH_AS,
    OPT_AUTO_UPDATE_INTERVAL,
    OPT_REMOVE_OLD,
    OPT_REMOVE_ENCTYPE,
    OPT_CHECK_REPLICATION,
    OPT_GMSA_NAME,
    OPT_GMSA_KEYTAB,
    OPT_VERBOSE
};

static const struct option long_opts[] = {
    {"help",                    no_argument,       NULL, OPT_HELP},
    {"service",                 required_argument, NULL, 's'},
    {"remove-service",          required_argument, NULL, OPT_REMOVE_SERVICE},
    {"remove-unknown",          no_argument,       NULL, OPT_REMOVE_UNKNOWN},
    {"hostname",                required_argument, NULL, 'h'},
    {"no-canonical-name",       no_argument,       NULL, 'n'},
    {"old-account-password",    required_argument, NULL, OPT_OLD_ACCOUNT_PASSWORD},
    {"password",                required_argument, NULL, OPT_PASSWORD},
    {"dont-change-password",    no_argument,       NULL, OPT_DONT_CHANGE_PASSWORD},
    {"site",                    required_argument, NULL, OPT_SITE},
    {"enctypes",                required_argument, NULL, OPT_ENCTYPES},
    {"allow-weak-crypto",       no_argument,       NULL, OPT_ALLOW_WEAK_CRYPTO},
    {"enable",                  no_argument,       NULL, OPT_ENABLE},
    {"disable",                 no_argument,       NULL, OPT_DISABLE},
    {"no-pac",                  no_argument,       NULL, OPT_NO_PAC},
    {"disable-no-pac",          no_argument,       NULL, OPT_DISABLE_NO_PAC},
    {"use-service-account",     no_argument,       NULL, OPT_USE_SERVICE_ACCOUNT},
    {"delegation",              no_argument,       NULL, OPT_DELEGATION},
    {"disable-delegation",      no_argument,       NULL, OPT_DISABLE_DELEGATION},
    {"dont-expire-password",    no_argument,       NULL, OPT_DONT_EXPIRE_PASSWORD},
    {"dont-update-dnshostname", no_argument,       NULL, OPT_DONT_UPDATE_DNSHOSTNAME},
    {"do-expire-password",      no_argument,       NULL, OPT_DO_EXPIRE_PASSWORD},
    {"computer-name",           required_argument, NULL, OPT_COMPUTER_NAME},
    {"account-name",            required_argument, NULL, OPT_COMPUTER_NAME},
    {"upn",                     required_argument, NULL, OPT_UPN},
    {"keytab",                  required_argument, NULL, 'k'},
    {"base",                    required_argument, NULL, 'b'},
    {"description",             required_argument, NULL, OPT_DESCRIPTION},
    {"os-name",                 optional_argument, NULL, OPT_OS_NAME},
    {"os-version",              optional_argument, NULL, OPT_OS_VERSION},
    {"server",                  required_argument, NULL, OPT_SERVER},
    {"server-behind-nat",       no_argument,       NULL, OPT_SERVER_BEHIND_NAT},
    {"realm",                   required_argument, NULL, OPT_REALM},
    {"no-reverse-lookups",      no_argument,       NULL, 'N'},
    {"set-samba-secret",        no_argument,       NULL, OPT_SET_SAMBA_SECRET},
    {"use-samba-cmd",           required_argument, NULL, OPT_USE_SAMBA_CMD},
    {"user-creds-only",         no_argument,       NULL, OPT_USER_CREDS_ONLY},
    {"keytab-auth-as",          required_argument, NULL, OPT_KEYTAB_AUTH_AS},
    {"auto-update-interval",    required_argument, NULL, OPT_AUTO_UPDATE_INTERVAL},
    {"sasl-mechanisms",         required_argument, NULL, 'm'},
    {"remove-old",              required_argument, NULL, OPT_REMOVE_OLD},
    {"remove-enctype",          required_argument, NULL, OPT_REMOVE_ENCTYPE},
    {"check-replication",       no_argument,       NULL, OPT_CHECK_REPLICATION},
    {"gmsa-name",                required_argument, NULL, OPT_GMSA_NAME},
    {"gmsa-keytab",              required_argument, NULL, OPT_GMSA_KEYTAB},
    {"verbose",                 no_argument,       NULL, OPT_VERBOSE},
    {NULL, 0, NULL, 0}
};

Globals *Globals::instance;

int main(int argc, char *argv [])
{
    /* unbuffer stdout. */
    setbuf(stdout, NULL);
    initialize_g_context();

    msktutil_exec *exec = Globals::exec();
    msktutil_flags *flags = Globals::flags();

    if (argc > 1 &&
        (!strcmp(argv[1], "-v") || !strcmp(argv[1], "--version"))) {
        do_version();
        return 0;
    }
    if (argc > 1 && !strcmp(argv[1], "--help")) {
        do_help();
        return 0;
    }

    if (argc <= 1) {
        goto error;
    }

    /* determine MODE */
    if (!strcmp(argv[1], "create")) {
        exec->set_mode(MODE_CREATE);
    } else if (!strcmp(argv[1], "update")) {
        exec->set_mode(MODE_UPDATE);
    } else if (!strcmp(argv[1], "auto-update")) {
        exec->set_mode(MODE_AUTO_UPDATE);
    } else if (!strcmp(argv[1], "gmsa-retrieve")) {
        exec->set_mode(MODE_GMSA_RETRIEVE);
    } else if (!strcmp(argv[1], "pre-create")) {
        exec->set_mode(MODE_PRECREATE);
        flags->user_creds_only = true;
    } else if (!strcmp(argv[1], "flush")) {
        exec->set_mode(MODE_FLUSH);
    } else if (!strcmp(argv[1], "cleanup")) {
        exec->set_mode(MODE_CLEANUP);
    } else if (!strcmp(argv[1], "delete")) {
        exec->set_mode(MODE_DELETE);
    } else if (!strcmp(argv[1], "reset")) {
        exec->set_mode(MODE_RESET);
    } else {
        fprintf(stderr, "Unknown command: '%s'\n", argv[1]);
        goto error;
    }

    {
        int optc;
        /* getopt_long() scans starting at argv[1]/optind=1 by its own
         * convention (argv[0] is assumed to be the program name) --
         * shift by one position so it scans from the flags that
         * follow the mode argument, never the mode itself. */
        int sub_argc = argc - 1;
        char **sub_argv = argv + 1;

        while ((optc = getopt_long(sub_argc, sub_argv, ":s:h:nk:b:Nm:",
                                   long_opts, NULL)) != -1) {
            switch (optc) {
            case OPT_HELP:
                do_help();
                return 0;
            case 's':
                exec->add_principals.push_back(optarg);
                break;
            case OPT_REMOVE_SERVICE:
                exec->remove_principals.push_back(optarg);
                break;
            case OPT_REMOVE_UNKNOWN:
                flags->remove_unknown = true;
                break;
            case 'h':
                flags->hostname = optarg;
                break;
            case 'n':
                flags->no_canonical_name = true;
                break;
            case OPT_OLD_ACCOUNT_PASSWORD:
                if (strcmp(optarg, "-") == 0) {
                    flags->old_account_password_from_stdin = true;
                } else {
                    flags->old_account_password = optarg;
                }
                break;
            case OPT_PASSWORD:
                flags->password_from_cmdline = true;
                if (strcmp(optarg, "-") == 0) {
                    flags->password_from_stdin = true;
                } else {
                    flags->password = optarg;
                }
                break;
            case OPT_DONT_CHANGE_PASSWORD:
                flags->dont_change_password = true;
                break;
            case OPT_SITE:
                flags->site = optarg;
                break;
            case OPT_ENCTYPES:
                if (!set_supportedEncryptionTypes(flags, optarg)) {
                    goto error;
                }
                break;
            case OPT_ALLOW_WEAK_CRYPTO:
                flags->allow_weak_crypto = true;
                break;
            case OPT_ENABLE:
                if (flags->disable_account == VALUE_ON) {
                    fprintf(stderr,
                            "Error: --enable and --disable are "
                            "mutually exclusive\n");
                    goto error;
                }
                flags->disable_account = VALUE_OFF;
                break;
            case OPT_DISABLE:
                if (flags->disable_account == VALUE_OFF) {
                    fprintf(stderr,
                            "Error: --enable and --disable are "
                            "mutually exclusive\n");
                    goto error;
                }
                flags->disable_account = VALUE_ON;
                break;
            case OPT_NO_PAC:
                flags->no_pac = VALUE_ON;
                break;
            case OPT_DISABLE_NO_PAC:
                flags->no_pac = VALUE_OFF;
                break;
            case OPT_USE_SERVICE_ACCOUNT:
                flags->use_service_account = true;
                break;
            case OPT_DELEGATION:
                flags->delegate = VALUE_ON;
                break;
            case OPT_DISABLE_DELEGATION:
                flags->delegate = VALUE_OFF;
                break;
            case OPT_DONT_EXPIRE_PASSWORD:
                flags->dont_expire_password = VALUE_ON;
                break;
            case OPT_DONT_UPDATE_DNSHOSTNAME:
                flags->dont_update_dnshostname = VALUE_ON;
                break;
            case OPT_DO_EXPIRE_PASSWORD:
                flags->dont_expire_password = VALUE_OFF;
                break;
            case OPT_COMPUTER_NAME:
                /* also reached via --account-name, same long_opts val */
                flags->sAMAccountName = optarg;
                break;
            case OPT_UPN:
                flags->set_userPrincipalName = true;
                flags->userPrincipalName = optarg;
                break;
            case 'k':
                flags->keytab_file = optarg;
                break;
            case 'b':
                flags->ldap_ou = optarg;
                break;
            case OPT_DESCRIPTION:
                flags->description = optarg;
                break;
            case OPT_OS_NAME:
                /* optional_argument only ever takes optarg from the
                 * same argv token, glued via '=' -- unlike
                 * required_argument, it never consumes a following
                 * token, so there's no "swallows the next flag"
                 * ambiguity here. No value given means auto-derive,
                 * resolved later in finalize_exec(). */
                flags->set_os_name = true;
                if (optarg) {
                    flags->os_name = optarg;
                }
                break;
            case OPT_OS_VERSION:
                flags->set_os_version = true;
                if (optarg) {
                    flags->os_version = optarg;
                }
                break;
            case OPT_SERVER:
                flags->server = optarg;
                break;
            case OPT_SERVER_BEHIND_NAT:
                flags->server_behind_nat = true;
                break;
            case OPT_REALM:
                flags->realm_name = optarg;
                break;
            case 'N':
                flags->no_reverse_lookups = true;
                break;
            case OPT_SET_SAMBA_SECRET:
                flags->set_samba_secret = true;
                break;
            case OPT_USE_SAMBA_CMD:
                flags->samba_cmd = optarg;
                break;
            case OPT_USER_CREDS_ONLY:
                flags->user_creds_only = true;
                break;
            case OPT_KEYTAB_AUTH_AS:
                flags->keytab_auth_princ = optarg;
                break;
            case OPT_AUTO_UPDATE_INTERVAL:
                flags->auto_update_interval = atoi(optarg);
                break;
            case 'm':
                flags->sasl_mechanisms = optarg;
                break;
            case OPT_REMOVE_OLD:
                flags->cleanup_days = atoi(optarg);
                break;
            case OPT_REMOVE_ENCTYPE: {
                int enctype = parse_enctype(optarg);
                if (enctype < 0) {
                    goto error;
                }
                flags->cleanup_enctype = enctype;
                break;
            }
            case OPT_CHECK_REPLICATION:
                flags->check_replication = true;
                break;
            case OPT_GMSA_NAME:
                flags->gmsa_name = optarg;
                break;
            case OPT_GMSA_KEYTAB:
                flags->gmsa_keytab_file = optarg;
                break;
            case OPT_VERBOSE:
                do_verbose();
                break;
            case ':':
                fprintf(stderr,
                        "Error: option '%s' requires an argument\n",
                        sub_argv[optind - 1]
                    );
                goto error;
            case '?':
            default:
                fprintf(stderr,
                        "Error: unknown parameter: %s\n",
                        sub_argv[optind - 1]
                    );
                goto error;
            }
        }

        if (optind < sub_argc) {
            fprintf(stderr,
                    "Error: unknown parameter: %s\n",
                    sub_argv[optind]
                );
            goto error;
        }
    }

    /* userPrincipalName is an identity attribute; it has no business
     * being set on a machine account. */
    if (flags->set_userPrincipalName && !flags->use_service_account) {
        fprintf(stderr,
                "Error: --upn can only be used with --use-service-account\n");
        goto error;
    }

    if (strcmp(flags->samba_cmd.c_str(),DEFAULT_SAMBA_CMD) &&
        !flags->set_samba_secret) {
        fprintf(stderr,
                "Error: --use-samba-cmd can only be used with "
                "--set-samba-secret\n");
        goto error;
    }

    /* Samba's secrets.tdb holds the machine trust account's password;
     * a service account's password has no business being written
     * there. */
    if (flags->set_samba_secret && flags->use_service_account) {
        fprintf(stderr,
                "Error: --set-samba-secret can only be used with a "
                "machine account, not --use-service-account\n");
        goto error;
    }

    /* A service account has no host identity of its own, so a
     * hostname has nothing to attach to for one. */
    if (!flags->hostname.empty() && flags->use_service_account) {
        fprintf(stderr,
                "Error: -h/--hostname can only be used with a "
                "machine account, not --use-service-account\n");
        goto error;
    }

#ifdef HEIMDAL
    /* Heimdal has no public API to resolve the per-user client keytab
     * get_default_keytab() picks for this on MIT, so there's no way
     * to find the right keytab without being told explicitly. */
    if (flags->use_service_account && flags->keytab_file.empty()) {
        fprintf(stderr,
                "Error: -k/--keytab is required together with "
                "--use-service-account on Heimdal\n");
        goto error;
    }
#endif

    /* Only create/update/auto-update/pre-create ever call
     * ldap_update_account() (directly, or implied by
     * ldap_create_account()) -- the attribute-write path these flags
     * feed -- reject explicitly elsewhere instead of silently doing
     * nothing. */
    if ((flags->set_os_name || flags->set_os_version) &&
        exec->mode != MODE_CREATE && exec->mode != MODE_UPDATE &&
        exec->mode != MODE_AUTO_UPDATE && exec->mode != MODE_PRECREATE) {
        fprintf(stderr,
                "Error: --os-name/--os-version can only be used with "
                "create, update, auto-update, or pre-create mode\n");
        goto error;
    }

    /* Not a legal attribute on a service account at all (systemMayContain
     * on "computer" only). */
    if ((flags->set_os_name || flags->set_os_version) &&
        flags->use_service_account) {
        fprintf(stderr,
                "Error: --os-name/--os-version can only be used with a "
                "machine account, not --use-service-account\n");
        goto error;
    }

    /* A machine account's own credentials can never write these
     * attributes -- reject up front rather than fail late with a
     * confusing "Insufficient access". */
    if ((flags->set_os_name || flags->set_os_version) &&
        !flags->user_creds_only) {
        fprintf(stderr,
                "Error: --os-name/--os-version require "
                "--user-creds-only: a machine account's own "
                "credentials can never write these attributes\n");
        goto error;
    }

    /* allow --dont-change-password only in update mode or when create
     * mode is called with --old-account-password */
    if (flags->dont_change_password &&
        !(exec->mode == MODE_UPDATE || exec->mode == MODE_CREATE)
        ) {
        fprintf(stderr,
                "Error: --dont-change-password can only be used in update or create mode\n"
            );
        goto error;
    }

    if (flags->dont_change_password && exec->mode == MODE_CREATE &&
        flags->old_account_password.empty() &&
        !flags->old_account_password_from_stdin) {
        fprintf(stderr,
                "Error: --dont-change-password needs --old-account-password <password|-> in create mode\n"
            );
        goto error;
    }

    /* allow --remove-enctype only in cleanup mode */
    if (exec->mode != MODE_CLEANUP &&
        flags->cleanup_enctype != VALUE_IGNORE) {
        fprintf(stderr,
                "Error: --remove-enctype can only be used in cleanup mode\n"
            );
        goto error;
    }

    /* allow --remove-old only in cleanup mode */
    if (exec->mode != MODE_CLEANUP && flags->cleanup_days != -1) {
        fprintf(stderr,
                "Error: --remove-old can only be used in cleanup mode\n"
            );
        goto error;
    }

    /* allow --remove-unknown only in modes that read the account's
     * current principals from AD and write the keytab */
    if (flags->remove_unknown &&
        exec->mode != MODE_CREATE && exec->mode != MODE_UPDATE &&
        exec->mode != MODE_AUTO_UPDATE) {
        fprintf(stderr,
                "Error: --remove-unknown can only be used in create, "
                "update, or auto-update mode\n"
            );
        goto error;
    }

    if (flags->enctypes == VALUE_ON) {
        /* set_supportedEncryptionTypes() already rejected any name
         * that doesn't map to an AD-expressible enctype, so
         * flags->supportedEncryptionTypes is always a non-empty, valid
         * bitmask here; only whether the local library can actually
         * use what was requested remains to be checked. */
        unsigned int unsupported =
            unsupported_ms_kerb_enctypes(flags->supportedEncryptionTypes);
        if (unsupported) {
            fprintf(stderr,
                    "Error: --enctypes 0x%x includes enctype(s) (0x%x) "
                    "not supported by the local Kerberos library\n",
                    flags->supportedEncryptionTypes,
                    unsupported
                );
            goto error;
        }
    }

    if (exec->mode == MODE_CLEANUP &&
        flags->cleanup_days == -1 &&
        flags->cleanup_enctype == VALUE_IGNORE) {
            fprintf(stderr,
                    "Error: cleanup mode needs --remove-old or "
                    "--remove-enctype\n"
                );
            goto error;
    }

    /* --gmsa-name/--gmsa-keytab only mean anything in gmsa-retrieve
     * mode */
    if ((!flags->gmsa_name.empty() || !flags->gmsa_keytab_file.empty()) &&
        exec->mode != MODE_GMSA_RETRIEVE) {
        fprintf(stderr,
                "Error: --gmsa-name/--gmsa-keytab can only be used in "
                "gmsa-retrieve mode\n"
            );
        goto error;
    }

    if (exec->mode == MODE_GMSA_RETRIEVE &&
        (flags->gmsa_name.empty() || flags->gmsa_keytab_file.empty())) {
        fprintf(stderr,
                "Error: gmsa-retrieve mode needs --gmsa-name and "
                "--gmsa-keytab\n"
            );
        goto error;
    }

    /* delete mode will only work with admin credentials */
    if (exec->mode == MODE_DELETE) {
        flags->user_creds_only = true;
    }

    /* reset mode will only work with admin credentials */
    if (exec->mode == MODE_RESET) {
        flags->user_creds_only = true;
    }

    /* Read any password(s) requested via "-" from stdin now, in a
     * fixed order (old before new) -- this is what lets both
     * --old-account-password - and --password - be given together:
     * each is just one more line read from the same stream, in the
     * order a human would naturally be prompted for them. */
    if (flags->old_account_password_from_stdin) {
        flags->old_account_password = read_password_stdin("Old password: ");
    }
    if (flags->password_from_stdin) {
        flags->password = read_password_stdin("Password: ");
    }

    try {
        return execute(exec, flags);
    } catch (Exception &e) {
        fprintf(stderr, "%s\n", e.what());
        exit(1);
    }

error:
    fprintf(stderr, "Type '%s --help' for usage.\n", PACKAGE_NAME);
    return 1;
}

Globals*
Globals::get() {
    if (instance==NULL) {
        instance = new Globals();
        instance->_flags = new msktutil_flags;
        instance->_exec = new msktutil_exec;
    }
    return instance;
}

void
Globals::set_supportedEncryptionTypes(char * value)
{
    _flags->enctypes = VALUE_ON;
    _flags->supportedEncryptionTypes = strtol(value, NULL, 0);
}


msktutil_flags::msktutil_flags() :
    password(),
    password_from_cmdline(false),
    password_from_stdin(false),
    old_account_password_from_stdin(false),
    ldap(NULL),
    set_userPrincipalName(false),
    set_os_name(false),
    set_os_version(false),
    no_reverse_lookups(false),
    no_canonical_name(false),
    server_behind_nat(false),
    set_samba_secret(false),
    samba_cmd(DEFAULT_SAMBA_CMD),
    check_replication(false),
    dont_change_password(false),
    remove_unknown(false),
    dont_expire_password(VALUE_IGNORE),
    dont_update_dnshostname(VALUE_OFF),
    disable_account(VALUE_IGNORE),
    no_pac(VALUE_IGNORE),
    delegate(VALUE_IGNORE),
    ad_userAccountControl(0),
    ad_enctypes(VALUE_IGNORE),
    ad_supportedEncryptionTypes(0),
    ad_kvno(KVNO_FAILURE),
    enctypes(VALUE_IGNORE),
    /* default values we *want* to support */
    supportedEncryptionTypes(DEFAULT_MS_KERB_ENCTYPES),
    auth_type(0),
    user_creds_only(false),
    use_service_account(false),
    use_gmsa(false),
    allow_weak_crypto(false),
    password_expired(false),
    auto_update_interval(30),
    sasl_mechanisms(DEFAULT_SASL_MECHANISMS),
    kvno(0),
    cleanup_days(-1),
    cleanup_enctype(VALUE_IGNORE)
{
}


msktutil_flags::~msktutil_flags()
{
    ldap_cleanup(this);
    init_password(this);
}


msktutil_exec::msktutil_exec() :
    mode(MODE_NONE)
{
}


msktutil_exec::~msktutil_exec()
{
    VERBOSE("Destroying msktutil_exec");
    remove_fake_krb5_conf();
    remove_ccache();
}
