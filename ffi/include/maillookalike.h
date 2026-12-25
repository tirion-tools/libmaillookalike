/* C ABI header for maillookalike-ffi (pure-Rust lookalike, IDN spoof-check, PSL, and link checks).
 * All returned `char*` strings are NUL-terminated UTF-8 owned by the caller; free with `ml_string_free`.
 */
#ifndef MAILLOOKALIKE_C_H
#define MAILLOOKALIKE_C_H

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct MlPsl MlPsl;
typedef struct MlLinkLists MlLinkLists;
typedef struct MlEngine MlEngine;

void ml_string_free(char* s);

MlPsl* ml_psl_load(const char* psl_text, char** out_error);
void ml_psl_free(MlPsl* psl);
char* ml_psl_registrable(const MlPsl* psl, const char* host);
bool ml_psl_has_known_tld(const MlPsl* psl, const char* host);

char* ml_url_parse_json(const char* raw);

MlLinkLists* ml_link_lists_compile_tsv(const char* tsv, char** out_error);
void ml_link_lists_free(MlLinkLists* lists);
char* ml_links_assess_json(const char* facts_json, const MlPsl* psl, const MlLinkLists* lists, char** out_error);

MlEngine* ml_engine_create(const MlPsl* psl, const char* options_json, char** out_error);
void ml_engine_free(MlEngine* engine);
bool ml_engine_set_profile_json(MlEngine* engine, const char* profile_json, char** out_error);
char* ml_engine_check_host_json(const MlEngine* engine, const char* host);
char* ml_engine_check_sender_json(const MlEngine* engine, const char* display_name, const char* address,
                                  const char* verified_domain);

#ifdef __cplusplus
}
#endif

#endif /* MAILLOOKALIKE_C_H */
