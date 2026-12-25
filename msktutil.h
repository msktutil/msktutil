/*
 *----------------------------------------------------------------------------
 *
 * msktutil.h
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

#ifndef __msktutil_h__
#define __msktutil_h__


#include "config.h"

#include <stdio.h>
#include <stdarg.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <ctype.h>
#include <stdlib.h>
#include <errno.h>
#include <time.h>
#include <limits.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <ldap.h>
#include <list>

#ifdef HAVE_COM_ERR_H
# ifdef COM_ERR_NEEDS_EXTERN_C
  extern "C" {
# endif
#include <com_err.h>
# ifdef COM_ERR_NEEDS_EXTERN_C
 }
# endif
#endif
#include <krb5.h>


#include <stdexcept>
#include <string>
#include <vector>
#include <memory>

#ifndef PACKAGE_NAME
#define PACKAGE_NAME "msktutil"
#endif
#define PASSWORD_LEN                    63
#define MAX_HOSTNAME_LEN                255
#define MAX_TRIES                       10
#define MAX_SAM_ACCOUNT_LEN             20
#define MAX_DEF_MACH_PASS_LEN           14
#define MAX_DOMAIN_CONTROLLERS          20


#ifndef TMP_DIR
#define TMP_DIR                         "/tmp"
#endif


/* In case it's not in krb5.h */
#ifndef MAX_KEYTAB_NAME_LEN
#define  MAX_KEYTAB_NAME_LEN            1100
#endif

/* From SAM.H */
#define UF_WORKSTATION_TRUST_ACCOUNT    0x00001000
#define UF_ACCOUNT_DISABLE              0x00000002
#define UF_NORMAL_ACCOUNT               0x00000200
#define UF_DONT_EXPIRE_PASSWORD         0x00010000
#define UF_TRUSTED_FOR_DELEGATION       0x00080000
#define UF_USE_DES_KEY_ONLY             0x00200000
#define UF_NO_AUTH_DATA_REQUIRED        0x02000000

/* for msDs-supportedEncryptionTypes bit defines */
#define MS_KERB_ENCTYPE_DES_CBC_CRC             0x01
#define MS_KERB_ENCTYPE_DES_CBC_MD5             0x02
#define MS_KERB_ENCTYPE_RC4_HMAC_MD5            0x04

/* MIT krb5 names these ENCTYPE_*; Heimdal names them ETYPE_* instead,
 * and only provides an ENCTYPE_* compat alias for the two older
 * SHA1-96 variants below, not the two newer SHA2 (RFC 8009) ones --
 * so each needs a portable alias picking whichever spelling this
 * build's krb5.h actually declares, for msktkrb5.cpp's enctype table
 * to reference. The numeric encoding is identical either way (both
 * follow the same IANA/RFC 3961 registry). */
#if HAVE_DECL_ENCTYPE_AES128_CTS_HMAC_SHA1_96
#define MSKTUTIL_ENCTYPE_AES128_CTS_HMAC_SHA1_96 ENCTYPE_AES128_CTS_HMAC_SHA1_96
#elif HAVE_DECL_ETYPE_AES128_CTS_HMAC_SHA1_96
#define MSKTUTIL_ENCTYPE_AES128_CTS_HMAC_SHA1_96 ETYPE_AES128_CTS_HMAC_SHA1_96
#endif

#if HAVE_DECL_ENCTYPE_AES256_CTS_HMAC_SHA1_96
#define MSKTUTIL_ENCTYPE_AES256_CTS_HMAC_SHA1_96 ENCTYPE_AES256_CTS_HMAC_SHA1_96
#elif HAVE_DECL_ETYPE_AES256_CTS_HMAC_SHA1_96
#define MSKTUTIL_ENCTYPE_AES256_CTS_HMAC_SHA1_96 ETYPE_AES256_CTS_HMAC_SHA1_96
#endif

#if HAVE_DECL_ENCTYPE_AES128_CTS_HMAC_SHA256_128
#define MSKTUTIL_ENCTYPE_AES128_CTS_HMAC_SHA256_128 ENCTYPE_AES128_CTS_HMAC_SHA256_128
#elif HAVE_DECL_ETYPE_AES128_CTS_HMAC_SHA256_128
#define MSKTUTIL_ENCTYPE_AES128_CTS_HMAC_SHA256_128 ETYPE_AES128_CTS_HMAC_SHA256_128
#endif

#if HAVE_DECL_ENCTYPE_AES256_CTS_HMAC_SHA384_192
#define MSKTUTIL_ENCTYPE_AES256_CTS_HMAC_SHA384_192 ENCTYPE_AES256_CTS_HMAC_SHA384_192
#elif HAVE_DECL_ETYPE_AES256_CTS_HMAC_SHA384_192
#define MSKTUTIL_ENCTYPE_AES256_CTS_HMAC_SHA384_192 ETYPE_AES256_CTS_HMAC_SHA384_192
#endif

/* Define these if the system supports them, otherwise define to 0. */
#if HAVE_DECL_ENCTYPE_AES128_CTS_HMAC_SHA1_96 || HAVE_DECL_ETYPE_AES128_CTS_HMAC_SHA1_96
#define MS_KERB_ENCTYPE_AES128_CTC_HMAC_SHA1_96 0x08
#else
#define MS_KERB_ENCTYPE_AES128_CTC_HMAC_SHA1_96 0
#endif

#if HAVE_DECL_ENCTYPE_AES256_CTS_HMAC_SHA1_96 || HAVE_DECL_ETYPE_AES256_CTS_HMAC_SHA1_96
#define MS_KERB_ENCTYPE_AES256_CTS_HMAC_SHA1_96 0x10
#else
#define MS_KERB_ENCTYPE_AES256_CTS_HMAC_SHA1_96 0
#endif

#if HAVE_DECL_ENCTYPE_AES128_CTS_HMAC_SHA256_128 || HAVE_DECL_ETYPE_AES128_CTS_HMAC_SHA256_128
#define MS_KERB_ENCTYPE_AES128_CTS_HMAC_SHA256_128 0x40
#else
#define MS_KERB_ENCTYPE_AES128_CTS_HMAC_SHA256_128 0
#endif

#if HAVE_DECL_ENCTYPE_AES256_CTS_HMAC_SHA384_192 || HAVE_DECL_ETYPE_AES256_CTS_HMAC_SHA384_192
#define MS_KERB_ENCTYPE_AES256_CTS_HMAC_SHA384_192 0x80
#else
#define MS_KERB_ENCTYPE_AES256_CTS_HMAC_SHA384_192 0
#endif

#define MS_KERB_DES_ENCTYPES \
    ( MS_KERB_ENCTYPE_DES_CBC_CRC | \
      MS_KERB_ENCTYPE_DES_CBC_MD5 )

#define DEFAULT_MS_KERB_ENCTYPES \
    ( MS_KERB_ENCTYPE_RC4_HMAC_MD5 | \
      MS_KERB_ENCTYPE_AES128_CTC_HMAC_SHA1_96 | \
      MS_KERB_ENCTYPE_AES256_CTS_HMAC_SHA1_96 )

#define KVNO_FAILURE                    -1

#define DEFAULT_SAMBA_CMD "net changesecretpw -f -i"

/* Default candidate SASL mechanisms */
#define DEFAULT_SASL_MECHANISMS "GSS-SPNEGO GSSAPI"

/* Default timeout, in seconds, bounding how long msktutil will wait
 * on a domain controller: probing its availability
 * (msktname.cpp's connect_with_timeout()), the actual krb5 protocol
 * traffic once a server has been chosen (msktconf.cpp's generated
 * fake krb5.conf), and LDAP bind/search/modify calls
 * (ldapconnection.cpp). */
#define DC_TIMEOUT 5

/* Ways we can authenticate */
enum auth_types {
    AUTH_NONE = 0,
    AUTH_FROM_SAM_KEYTAB,
    AUTH_FROM_SAM_UPPERCASE_KEYTAB,
    AUTH_FROM_DEFAULT_MACHINE_PASSWORD,
    AUTH_FROM_USER_CREDS,
    AUTH_FROM_SUPPLIED_PASSWORD,
    AUTH_FROM_SUPPLIED_EXPIRED_PASSWORD,
    AUTH_FROM_EXPLICIT_KEYTAB,
};

class LDAPConnection;

enum msktutil_val {
    VALUE_OFF = 0,
    VALUE_ON = 1,
    VALUE_IGNORE = 2
};

extern int g_verbose;

enum msktutil_mode {
    MODE_NONE = 0,
    MODE_CREATE,
    MODE_UPDATE,
    MODE_AUTO_UPDATE,
    MODE_GMSA_RETRIEVE,
    MODE_FLUSH,
    MODE_CLEANUP,
    MODE_PRECREATE,
    MODE_DELETE,
    MODE_RESET
};


class msktutil_flags {
public:
    std::string keytab_file;
    std::string keytab_writename;
    std::string keytab_readname;
    std::string keytab_auth_princ;
    std::string gmsa_name;
    std::string gmsa_keytab_file;
    std::string gmsa_keytab_writename;
    std::string ldap_ou;
    std::string hostname;
    std::string description;
    std::string os_name;
    std::string os_version;
    std::string server;
    std::string realm_name;
    std::string lower_realm_name;
    std::string base_dn;
    std::string sAMAccountName;
    std::string sAMAccountName_nodollar;
    std::string sAMAccountName_uppercase;
    std::string password;
    bool password_from_cmdline;
    bool password_from_stdin;
    std::string userPrincipalName;
    std::string old_account_password;
    bool old_account_password_from_stdin;
    std::string site;
    LDAPConnection* ldap;
    std::string ad_dn;
    std::string ad_dnsHostName;
    std::string ad_userPrincipalName;
    std::vector<std::string> ad_principals;

    bool set_userPrincipalName;
    bool set_os_name;
    bool set_os_version;
    bool no_reverse_lookups;
    bool no_canonical_name;
    bool server_behind_nat;
    bool set_samba_secret;
    std::string samba_cmd;
    bool check_replication;
    bool dont_change_password;
    bool remove_unknown;

    msktutil_val dont_expire_password;
    msktutil_val dont_update_dnshostname;
    msktutil_val disable_account;
    msktutil_val no_pac;
    msktutil_val delegate;
    unsigned int ad_userAccountControl; /* value AD has now */
    int ad_enctypes;    /* if msDs-supportedEncryptionTypes in AD */
    unsigned int ad_supportedEncryptionTypes; /* value AD has now */
    krb5_kvno ad_kvno; /* value AD has now */
    std::vector<unsigned char> ad_managed_password_blob; /* raw msDS-ManagedPassword, gmsa-retrieve only */
    int enctypes;       /* if --enctypes parameter was set */
    unsigned int supportedEncryptionTypes;

    int auth_type;
    bool user_creds_only;
    bool use_service_account;
    bool use_gmsa; /* internal only, no --use-gmsa CLI flag -- set by
                    * gmsa-retrieve mode itself */
    bool allow_weak_crypto;
    bool password_expired;
    int auto_update_interval;
    std::string sasl_mechanisms;
    krb5_kvno kvno;
    int cleanup_days;
    int cleanup_enctype;
    msktutil_flags();

private:
    msktutil_flags operator=(const msktutil_flags& other);
    msktutil_flags(const msktutil_flags& other);
    ~msktutil_flags();
};

class msktutil_exec {
public:
    msktutil_mode mode;
    std::vector<std::string> add_principals;
    std::vector<std::string> remove_principals;

    msktutil_exec();

    ~msktutil_exec();
    void set_mode(msktutil_mode mode);
};


class Globals {
    msktutil_flags* _flags;
    msktutil_exec* _exec;
    static Globals *instance;

public:
    static Globals* get();
    static msktutil_flags *flags() {
        return Globals::get()->_flags;
    }
    static msktutil_exec *exec() {
        return Globals::get()->_exec;
    }
    void set_supportedEncryptionTypes(char * value);
};

/* Prototypes */
extern std::string create_default_machine_password(const std::string &sAMAccountName);
extern void ldap_cleanup(msktutil_flags *);
extern void init_password(msktutil_flags *);

/* 100ns ticks per second -- the unit every Windows FILETIME value,
 * absolute or duration, is expressed in. */
const long long FILETIME_TICKS_PER_SECOND = 10000000LL;

/* Ticks between the FILETIME epoch (1601-01-01) and the Unix epoch
 * (1970-01-01), in the same 100ns units. */
const long long FILETIME_EPOCH_BIAS_1601_TO_1970 = 116444736000000000LL;

/* Converts an absolute FILETIME (100ns ticks since 1601-01-01) to a
 * Unix time_t instant, including negative results for dates before
 * 1970. */
extern time_t filetime_to_unix_time(long long filetime);

/* Converts a FILETIME *duration* (100ns ticks, not anchored to any
 * epoch) into the Unix time_t instant that many ticks from now. */
extern time_t filetime_duration_from_now(long long duration);

/* A gMSA's current (and, if present, previous) password, decoded from
 * the raw MSDS-MANAGEDPASSWORD_BLOB, plus the two validity intervals
 * carried in the same blob header -- see parse_managed_password(). */
struct ManagedPassword {
    std::string current_password;    /* UTF-8, decoded from UTF-16LE */
    std::string previous_password;   /* UTF-8, decoded; empty if absent */
    time_t query_password_valid_until;
    time_t unchanged_password_valid_until;
};

/* Parses a raw msDS-ManagedPassword value (MSDS-MANAGEDPASSWORD_BLOB,
 * [MS-ADTS] 3.1.1.4.5.2) into a ManagedPassword. Throws Exception if
 * the blob fails validation (unsupported version, length mismatch, or
 * any offset outside the blob's own bounds). */
extern ManagedPassword parse_managed_password(const std::vector<unsigned char> &blob);

/* Reads a single password from stdin: a prompt (shown on stderr, with
 * terminal echo suppressed) if stdin is a tty, otherwise just a plain
 * line read, for scripted use. <prompt> is only ever shown in the
 * interactive case. */
extern std::string read_password_stdin(const char *prompt);
extern std::string get_default_hostname(bool no_canonical_name = false);
extern void get_default_os_info(std::string &name, std::string &version);
extern void get_default_keytab(msktutil_flags *);
extern bool get_account_name_from_keytab(msktutil_flags *);
extern std::string get_salt(msktutil_flags *);
extern void get_default_ou(msktutil_flags *);
extern unsigned int unsupported_ms_kerb_enctypes(unsigned int ms_enctypes);
extern unsigned int ad_bit_for_enctype(krb5_enctype enctype);
extern std::vector<krb5_enctype> ms_kerb_enctypes();
extern std::string describe_enctype(krb5_enctype enctype);
extern std::string describe_ms_kerb_enctypes(unsigned int ms_enctypes);

extern void ldap_get_base_dn(msktutil_flags *);
extern std::string get_default_samaccountname(msktutil_flags *);
extern std::string get_short_hostname(msktutil_flags *);
extern void qualify_principal_vec(std::vector<std::string> &, msktutil_flags *);
extern int flush_keytab(msktutil_flags *);
extern void cleanup_keytab(msktutil_flags *);
extern std::vector<std::string> get_account_principals(msktutil_flags *);
extern std::vector<std::string> get_default_account_principals(msktutil_flags *);
extern std::vector<std::string> get_keytab_principals(msktutil_flags *);
extern void update_keytab(msktutil_flags *);
extern void update_gmsa_keytab(msktutil_flags *, const ManagedPassword &);
extern void add_keytab_entries(msktutil_flags *);
extern void remove_keytab_entries(msktutil_flags *,std::vector<std::string>);
extern void remove_unknown_keytab_entries(msktutil_flags *);
extern void add_principal_keytab(const std::string &,
                                 const std::string &,
                                 const std::vector<int32_t> &,
                                 const std::string &,
                                 msktutil_flags *);
extern int ldap_flush_principals(msktutil_flags *,
                                 const std::vector<std::string> &);
extern int set_password(msktutil_flags *);
extern krb5_kvno ldap_get_kvno(msktutil_flags *);
extern time_t ldap_get_pwdLastSet(msktutil_flags *);
extern std::vector<std::string> ldap_list_principals(msktutil_flags *);
extern int ldap_add_principal(const std::string &, msktutil_flags *);
int ldap_remove_principal(const std::string &principal, msktutil_flags *flags);
extern std::string get_dc_host(const std::string &realm_name, const std::string &site_name,
                               const bool);
extern bool ldap_read_account(msktutil_flags *);
extern void ldap_update_account(msktutil_flags *);
extern bool ldap_fetch_account_principals(msktutil_flags *);
extern void ldap_create_account(msktutil_flags *);
extern int ldap_delete_account(msktutil_flags *);
extern void create_fake_krb5_conf(msktutil_flags *);
extern void remove_fake_krb5_conf();
extern void remove_ccache();
int find_working_creds(msktutil_flags *flags);
bool get_creds(msktutil_flags *flags);
int generate_new_password(msktutil_flags *flags);

/* Verbose messages */
#define VERBOSE(text...) if (g_verbose) { fprintf(stdout, " -- %s: ", __FUNCTION__); fprintf(stdout, ## text); fprintf(stdout, "\n"); }

/* Fatal error */
void error_exit(const char *text);

/* To be used by higher level error messages, like krb5 */
void v_error_exit(const char* format, ...);

/* printf into a C++ string. */
std::string sform(const char* format, ...);

/* Return true if <str> ends with <suffix>, false otherwise */
bool ends_with(std::string const &str, std::string const &suffix);

/* Return true if <str> looks like a principal name in the local realm
 * (case insensitive) */
bool is_in_realm(std::string str, msktutil_flags *flags);

/* Rewrite a leading "HOST/" service class to msktutil's own "host/"
 * convention; leaves anything else unchanged. */
std::string normalize_host_spn(std::string principal);

class Exception : public std::exception
{
  protected:
    std::string m_message;

    /* Prohibit assignment */
    Exception& operator=(const Exception&);

  public:
    /* Constructors */

    /* Default construction with no message uses "Exception" */
    Exception() : m_message("Exception") { }
    explicit Exception(char const * simple_string) : m_message(simple_string) {}
    explicit Exception(const std::string &str) : m_message(str) {}
    Exception(const Exception& src) : exception(), m_message(src.m_message)  {}

    virtual ~Exception() throw() {};
    char const * what() const throw() { return m_message.c_str(); }
};

class KRB5Exception : public Exception
{
  protected:
    krb5_error_code m_err;
  public:
    explicit KRB5Exception(const std::string &func, krb5_error_code err) :
        Exception(sform("Error: %s failed: %s", func.c_str(), error_message(err)))
    { m_err = err; }
    krb5_error_code err() const throw() { return m_err; }

};

class LDAPException : public Exception
{
  public:
    explicit LDAPException(const std::string &func, int err) :
        Exception(sform("Error: %s failed: %s", func.c_str(), ldap_err2string(err)))
    {}
};

#ifdef __GNUC__
#define ATTRUNUSED __attribute__((unused))
#else
#define ATTRUNUSED
#endif


#include "krb5wrap.h"
#include "ldapconnection.h"
#include "msktname.h"



#endif

