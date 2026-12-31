/* C ABI header for maillookalike-ffi (pure-Rust lookalike, IDN spoof-check, PSL, and link checks).
 * All returned `char*` strings are NUL-terminated UTF-8 owned by the caller; free with `ml_string_free`.
 */
#ifndef MAILLOOKALIKE_C_H
#define MAILLOOKALIKE_C_H

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct MlPsl MlPsl;
typedef struct MlLinkLists MlLinkLists;
typedef struct MlEngine MlEngine;

void ml_string_free(char* s);

MlPsl* ml_psl_load(const char* psl_text, char** out_error);
MlPsl* ml_psl_load_with_fixtures(const char* psl_text, const char* fixtures_json, char** out_error);
void ml_psl_free(MlPsl* psl);
char* ml_psl_registrable(const MlPsl* psl, const char* host);
bool ml_psl_listed(const MlPsl* psl, const char* suffix);
bool ml_psl_has_known_tld(const MlPsl* psl, const char* host);

char* ml_url_parse_json(const char* raw);
char* ml_host_forms_json(const char* host);
char* ml_parse_ipv4(const char* host);
char* ml_percent_decode(const char* s);
char* ml_clean_url(const char* url);

MlLinkLists* ml_link_lists_compile_tsv(const char* tsv, char** out_error);
MlLinkLists* ml_link_lists_compile_json(const char* data_json, char** out_error);
void ml_link_lists_free(MlLinkLists* lists);
char* ml_links_assess_json(const char* facts_json, const MlPsl* psl, const MlLinkLists* lists, char** out_error);
char* ml_url_shaped_host(const char* text, const MlPsl* psl);
bool ml_has_invisible(const char* text);

MlEngine* ml_engine_create(const MlPsl* psl, const char* options_json, char** out_error);
void ml_engine_free(MlEngine* engine);
bool ml_engine_set_profile_json(MlEngine* engine, const char* profile_json, char** out_error);
char* ml_engine_check_host_json(const MlEngine* engine, const char* host);
char* ml_engine_check_display_name_json(const MlEngine* engine, const char* display_name, const char* address,
                                        const char* verified_domain);
char* ml_engine_check_sender_json(const MlEngine* engine, const char* display_name, const char* address,
                                  const char* verified_domain);
char* ml_engine_registrable_domain(const MlEngine* engine, const char* ace_host);
char* ml_engine_skeleton(const MlEngine* engine, const char* utf8);
char* ml_engine_domain_keys_json(const MlEngine* engine, const char* unicode);
size_t ml_engine_index_bytes(const MlEngine* engine);

#ifdef __cplusplus
}
#endif

#endif /* MAILLOOKALIKE_C_H */
