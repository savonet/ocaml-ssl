/*
 * Copyright (C) 2003-2026 Samuel Mimram
 *
 * This file is part of Ocaml-ssl.
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA  02110-1301  USA
 */

/**
 * Libssl bindings for OCaml.
 *
 * @author Samuel Mimram
 */

/*
 * WARNING: because of thread callbacks, all ssl functions should be in
 * blocking sections.
 */

#include <assert.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CAML_NAME_SPACE
#include <caml/alloc.h>
#include <caml/bigarray.h>
#include <caml/callback.h>
#include <caml/custom.h>
#include <caml/fail.h>
#include <caml/memory.h>
#include <caml/mlvalues.h>
#include <caml/threads.h>
#include <caml/unixsupport.h>

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/tls1.h>
#include <openssl/x509v3.h>

#if !defined(OPENSSL_VERSION_MAJOR) || OPENSSL_VERSION_MAJOR < 3
#error "ocaml-ssl requires OpenSSL 3.0 or later"
#endif

#ifdef WIN32
#include <windows.h>
#endif

static int client_verify_callback(int, X509_STORE_CTX *);
static value vclient_verify_callback = Val_int(0);

CAMLprim value ocaml_ssl_get_version() {
  CAMLparam0();
  CAMLlocal1(result);
  result = caml_alloc_tuple(3);
  Store_field(result, 0, Val_int(OPENSSL_VERSION_MAJOR));
  Store_field(result, 1, Val_int(OPENSSL_VERSION_MINOR));
  Store_field(result, 2, Val_int(OPENSSL_VERSION_PATCH));
  CAMLreturn(result);
}

/*******************
 * Data structures *
 *******************/

/* Contexts */

#define Ctx_val(v) (*((SSL_CTX **)Data_custom_val(v)))

static void finalize_ctx(value block) {
  SSL_CTX *ctx = Ctx_val(block);
  SSL_CTX_free(ctx);
}

static struct custom_operations ctx_ops = {
    "ocaml_ssl_ctx",          finalize_ctx,
    custom_compare_default,   custom_hash_default,
    custom_serialize_default, custom_deserialize_default};

/* Sockets */

#define SSL_val(v) (*((SSL **)Data_custom_val(v)))

static void finalize_ssl_socket(value block) {
  SSL *ssl = SSL_val(block);
  SSL_free(ssl);
}

static struct custom_operations socket_ops = {
    "ocaml_ssl_socket",  finalize_ssl_socket,      custom_compare_default,
    custom_hash_default, custom_serialize_default, custom_deserialize_default};

/******************
 * Initialization *
 ******************/

CAMLprim value ocaml_ssl_init(value use_threads) {
  CAMLparam1(use_threads);

  OPENSSL_init_ssl(OPENSSL_INIT_LOAD_SSL_STRINGS |
                       OPENSSL_INIT_LOAD_CRYPTO_STRINGS,
                   NULL);

  CAMLreturn(Val_unit);
}

CAMLprim value ocaml_ssl_get_error_code(value socket, value ret) {
  CAMLparam1(socket);
  int err;
  err = SSL_get_error(SSL_val(socket), Int_val(ret));
  CAMLreturn(Val_int(err));
}

CAMLprim value ocaml_ssl_get_error_string(value unit) {
  CAMLparam1(unit);
  char buf[256];
  ERR_error_string_n(ERR_get_error(), buf, sizeof(buf));
  CAMLreturn(caml_copy_string(buf));
}

CAMLprim value ocaml_ssl_error_struct(value err_func) {
  CAMLparam1(err_func);
  CAMLlocal3(result, libval, reasonval);
  unsigned long code = 0;
  switch (Int_val(err_func)) {
  case 0:
    code = ERR_get_error();
    break;
  case 1:
    code = ERR_peek_error();
    break;
  case 2:
    code = ERR_peek_last_error();
    break;
  }
  result = caml_alloc_tuple(4);
  const char *lib = ERR_lib_error_string(code);
  const char *reason = ERR_reason_error_string(code);
  if (lib != NULL) {
    libval = caml_alloc_some(caml_copy_string(lib));
  } else {
    libval = Val_none;
  }
  if (reason != NULL) {
    reasonval = caml_alloc_some(caml_copy_string(reason));
  } else {
    reasonval = Val_none;
  }
  Store_field(result, 0, Val_int(ERR_GET_LIB(code)));
  Store_field(result, 1, Val_int(ERR_GET_REASON(code)));
  Store_field(result, 2, libval);
  Store_field(result, 3, reasonval);

  CAMLreturn(result);
}
/* OpenSSL takes NUL-terminated strings, where an embedded NUL would silently
 * truncate a name or a path. */
static void check_c_string(value string, const char *function_name) {
  if (!caml_string_is_c_safe(string))
    caml_invalid_argument_value(
        caml_alloc_sprintf("%s: NUL byte in string", function_name));
}

/*****************************
 * Context-related functions *
 *****************************/

static int protocol_flags[] = {SSL_OP_NO_SSLv2 | SSL_OP_NO_SSLv3,
                               SSL_OP_NO_SSLv3,
                               SSL_OP_NO_TLSv1,
                               SSL_OP_NO_TLSv1_1,
                               SSL_OP_NO_TLSv1_2,
                               SSL_OP_NO_TLSv1_3};

static const SSL_METHOD *get_method(int type) {
  const SSL_METHOD *method = NULL;

  caml_release_runtime_system();
  switch (type) {
  case 0:
    method = TLS_client_method();
    break;

  case 1:
    method = TLS_server_method();
    break;

  case 2:
    method = TLS_method();
    break;
  }

  caml_acquire_runtime_system();
  if (method == NULL) {
    caml_raise_constant(*caml_named_value("ssl_exn_method_error"));
  }
  return method;
}

static int ocaml_ssl_version_of_tls_version(int tls_version) {
  int ret;

  switch (tls_version) {
  case SSL3_VERSION:
    ret = 1;
    break;

  case TLS1_VERSION:
    ret = 2;
    break;

  case TLS1_1_VERSION:
    ret = 3;
    break;

  case TLS1_2_VERSION:
    ret = 4;
    break;

  case TLS1_3_VERSION:
    ret = 5;
    break;

  default:
    ret = -1;
    break;
  }

  return ret;
}

static int tls_version_of_ocaml_ssl_version(int ocaml_ssl_version) {
  int ret;

  switch (ocaml_ssl_version) {
  case 1:
    ret = SSL3_VERSION;
    break;

  case 2:
    ret = TLS1_VERSION;
    break;

  case 3:
    ret = TLS1_1_VERSION;
    break;

  case 4:
    ret = TLS1_2_VERSION;
    break;

  case 5:
    ret = TLS1_3_VERSION;
    break;

  default:
    ret = -1;
    break;
  }

  return ret;
}

value ocaml_ssl_ctx_set_min_proto_version(value context, value protocol) {
  CAMLparam2(context, protocol);

  SSL_CTX *ssl_context = Ctx_val(context);
  int ssl_protocol = tls_version_of_ocaml_ssl_version(Int_val(protocol));

  if (ssl_protocol < 0) {
    caml_invalid_argument("Illegal protocol version, valid values are "
                          "SSLv3, TLSv1, TLSv1_1, TLSv1_2 or TLSv1_3.");
  }

  if (!SSL_CTX_set_min_proto_version(ssl_context, ssl_protocol)) {
    caml_raise_constant(*caml_named_value("ssl_exn_context_error"));
  }

  CAMLreturn(Val_unit);
}

value ocaml_ssl_ctx_get_min_proto_version(value context) {
  CAMLparam1(context);

  SSL_CTX *ssl_context = Ctx_val(context);

  int tls_version = SSL_CTX_get_min_proto_version(ssl_context);

  int ret;

  if (tls_version == 0) {
    ret = 0;
  } else {
    ret = ocaml_ssl_version_of_tls_version(tls_version);

    if (ret == -1) {
      caml_failwith("Ssl.version");
    }
  }

  CAMLreturn(Val_int(ret));
}

value ocaml_ssl_ctx_set_max_proto_version(value context, value protocol) {
  CAMLparam2(context, protocol);

  SSL_CTX *ssl_context = Ctx_val(context);
  int ssl_protocol = tls_version_of_ocaml_ssl_version(Int_val(protocol));

  if (ssl_protocol < 0) {
    caml_invalid_argument("Illegal protocol version, valid values are "
                          "SSLv3, TLSv1, TLSv1_1, TLSv1_2 or TLSv1_3.");
  }

  if (!SSL_CTX_set_max_proto_version(ssl_context, ssl_protocol)) {
    caml_raise_constant(*caml_named_value("ssl_exn_context_error"));
  }

  CAMLreturn(Val_unit);
}

value ocaml_ssl_ctx_get_max_proto_version(value context) {
  CAMLparam1(context);

  SSL_CTX *ssl_context = Ctx_val(context);

  int tls_version = SSL_CTX_get_max_proto_version(ssl_context);

  int ret;

  if (tls_version == 0) {
    ret = 0;
  } else {
    ret = ocaml_ssl_version_of_tls_version(tls_version);

    if (ret == -1) {
      caml_failwith("Ssl.version");
    }
  }

  CAMLreturn(Val_int(ret));
}

/* Returns an error message on failure, NULL on success. */
static const char *set_protocol(SSL_CTX *ssl_context, int protocol) {
  /* Protocol 0 accepts any version, the others exactly one. For protocol 0,
     the minimum is 0, the lowest version the library supports: OpenSSL 4
     has no SSLv3 and rejects SSL3_VERSION as a minimum. */
  int min_proto =
      protocol == 0 ? 0 : tls_version_of_ocaml_ssl_version(protocol);
  int max_proto = protocol == 0 ? TLS1_3_VERSION : min_proto;

  if (min_proto < 0)
    return "Unknown method (this should not have happened, please report).";

  if (!SSL_CTX_set_min_proto_version(ssl_context, min_proto) ||
      !SSL_CTX_set_max_proto_version(ssl_context, max_proto))
    return "Failed to set protocol version";

  return NULL;
}

CAMLprim value ocaml_ssl_create_context(value protocol, value type) {
  CAMLparam2(protocol, type);
  CAMLlocal1(block);
  SSL_CTX *ctx;
  const char *protocol_error;
  const SSL_METHOD *method = get_method(Int_val(type));

  caml_release_runtime_system();

  ctx = SSL_CTX_new(method);
  if (!ctx) {
    caml_acquire_runtime_system();
    caml_raise_constant(*caml_named_value("ssl_exn_context_error"));
  }
  protocol_error = set_protocol(ctx, Int_val(protocol));
  if (protocol_error != NULL) {
    SSL_CTX_free(ctx);
    caml_acquire_runtime_system();
    caml_invalid_argument(protocol_error);
  }
  /* In non-blocking mode, accept a buffer with a different address on
     a write retry (since the GC may need to move it). In blocking
     mode, hide SSL_ERROR_WANT_(READ|WRITE) from us. */
  SSL_CTX_set_mode(ctx,
                   SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER | SSL_MODE_AUTO_RETRY);
  caml_acquire_runtime_system();

  block = caml_alloc_custom(&ctx_ops, sizeof(SSL_CTX *), 0, 1);
  Ctx_val(block) = ctx;
  CAMLreturn(block);
}

CAMLprim value ocaml_ssl_ctx_add_extra_chain_cert(value context, value cert) {
  CAMLparam2(context, cert);
  SSL_CTX *ctx = Ctx_val(context);
  int cert_data_length = caml_string_length(cert);
  char *cert_data = caml_stat_alloc(cert_data_length);
  char buf[256];
  X509 *x509_cert = NULL;
  BIO *cbio;

  memcpy(cert_data, String_val(cert), cert_data_length);
  caml_release_runtime_system();
  cbio = BIO_new_mem_buf((void *)cert_data, cert_data_length);
  x509_cert = PEM_read_bio_X509(cbio, NULL, 0, NULL);
  BIO_free(cbio);
  /* On success, the context takes ownership of the certificate. */
  if (NULL == x509_cert || SSL_CTX_add_extra_chain_cert(ctx, x509_cert) <= 0) {
    ERR_error_string_n(ERR_get_error(), buf, sizeof(buf));
    X509_free(x509_cert);
    caml_acquire_runtime_system();
    caml_stat_free(cert_data);
    caml_raise_with_arg(*caml_named_value("ssl_exn_certificate_error"),
                        caml_copy_string(buf));
  }
  caml_acquire_runtime_system();
  caml_stat_free(cert_data);

  CAMLreturn(Val_unit);
}

CAMLprim value ocaml_ssl_ctx_add_cert_to_store(value context, value cert) {
  CAMLparam2(context, cert);
  SSL_CTX *ctx = Ctx_val(context);
  int cert_data_length = caml_string_length(cert);
  char *cert_data = caml_stat_alloc(cert_data_length);
  char buf[256];
  X509 *x509_cert = NULL;
  BIO *cbio;

  memcpy(cert_data, String_val(cert), cert_data_length);
  caml_release_runtime_system();
  cbio = BIO_new_mem_buf((void *)cert_data, cert_data_length);
  x509_cert = PEM_read_bio_X509(cbio, NULL, 0, NULL);
  BIO_free(cbio);

  X509_STORE *store = SSL_CTX_get_cert_store(ctx);

  /* The store takes its own reference to the certificate. */
  if (NULL == x509_cert || X509_STORE_add_cert(store, x509_cert) <= 0) {
    ERR_error_string_n(ERR_get_error(), buf, sizeof(buf));
    X509_free(x509_cert);
    caml_acquire_runtime_system();
    caml_stat_free(cert_data);
    caml_raise_with_arg(*caml_named_value("ssl_exn_certificate_error"),
                        caml_copy_string(buf));
  }
  X509_free(x509_cert);
  caml_acquire_runtime_system();
  caml_stat_free(cert_data);

  CAMLreturn(Val_unit);
}

CAMLprim value ocaml_ssl_ctx_use_certificate(value context, value cert,
                                             value privkey) {
  CAMLparam3(context, cert, privkey);
  SSL_CTX *ctx = Ctx_val(context);
  char *cert_name, *privkey_name;
  char buf[256];

  check_c_string(cert, "Ssl.use_certificate");
  check_c_string(privkey, "Ssl.use_certificate");
  cert_name = caml_stat_strdup(String_val(cert));
  privkey_name = caml_stat_strdup(String_val(privkey));

  caml_release_runtime_system();
  if (SSL_CTX_use_certificate_chain_file(ctx, cert_name) <= 0) {
    ERR_error_string_n(ERR_get_error(), buf, sizeof(buf));
    caml_acquire_runtime_system();
    caml_stat_free(cert_name);
    caml_stat_free(privkey_name);
    caml_raise_with_arg(*caml_named_value("ssl_exn_certificate_error"),
                        caml_copy_string(buf));
  }
  if (SSL_CTX_use_PrivateKey_file(ctx, privkey_name, SSL_FILETYPE_PEM) <= 0) {
    ERR_error_string_n(ERR_get_error(), buf, sizeof(buf));
    caml_acquire_runtime_system();
    caml_stat_free(cert_name);
    caml_stat_free(privkey_name);
    caml_raise_with_arg(*caml_named_value("ssl_exn_private_key_error"),
                        caml_copy_string(buf));
  }
  if (!SSL_CTX_check_private_key(ctx)) {
    caml_acquire_runtime_system();
    caml_stat_free(cert_name);
    caml_stat_free(privkey_name);
    caml_raise_constant(*caml_named_value("ssl_exn_unmatching_keys"));
  }
  caml_acquire_runtime_system();
  caml_stat_free(cert_name);
  caml_stat_free(privkey_name);

  CAMLreturn(Val_unit);
}

enum certificate_error {
  CERTIFICATE_OK,
  CERTIFICATE_ERROR,
  PRIVATE_KEY_ERROR,
  UNMATCHING_KEYS
};

/* Runs with the runtime lock released, so that an encrypted key can be
 * decrypted by the context's password callback, which reacquires it. */
static enum certificate_error
use_certificate_from_buffers(SSL_CTX *ctx, const char *cert_data,
                             int cert_data_length, const char *privkey_data,
                             int privkey_data_length) {
  enum certificate_error error = CERTIFICATE_OK;
  X509 *x509_cert = NULL;
  EVP_PKEY *pkey = NULL;
  BIO *bio;

  bio = BIO_new_mem_buf((void *)cert_data, cert_data_length);
  x509_cert = PEM_read_bio_X509(bio, NULL, 0, NULL);
  BIO_free(bio);
  if (NULL == x509_cert || SSL_CTX_use_certificate(ctx, x509_cert) <= 0) {
    error = CERTIFICATE_ERROR;
    goto end;
  }

  bio = BIO_new_mem_buf((void *)privkey_data, privkey_data_length);
  pkey = PEM_read_bio_PrivateKey(bio, NULL, SSL_CTX_get_default_passwd_cb(ctx),
                                 SSL_CTX_get_default_passwd_cb_userdata(ctx));
  BIO_free(bio);
  if (NULL == pkey || SSL_CTX_use_PrivateKey(ctx, pkey) <= 0) {
    error = PRIVATE_KEY_ERROR;
    goto end;
  }

  if (!SSL_CTX_check_private_key(ctx))
    error = UNMATCHING_KEYS;

end:
  /* The context takes its own references to the certificate and key. */
  X509_free(x509_cert);
  EVP_PKEY_free(pkey);
  return error;
}

CAMLprim value ocaml_ssl_ctx_use_certificate_from_string(value context,
                                                         value cert,
                                                         value privkey) {
  CAMLparam3(context, cert, privkey);
  SSL_CTX *ctx = Ctx_val(context);
  int cert_data_length = caml_string_length(cert);
  int privkey_data_length = caml_string_length(privkey);
  char *cert_data = caml_stat_alloc(cert_data_length);
  char *privkey_data = caml_stat_alloc(privkey_data_length);
  enum certificate_error error;
  char buf[256];

  memcpy(cert_data, String_val(cert), cert_data_length);
  memcpy(privkey_data, String_val(privkey), privkey_data_length);
  caml_release_runtime_system();
  error = use_certificate_from_buffers(ctx, cert_data, cert_data_length,
                                       privkey_data, privkey_data_length);
  if (error != CERTIFICATE_OK)
    ERR_error_string_n(ERR_get_error(), buf, sizeof(buf));
  caml_acquire_runtime_system();
  caml_stat_free(cert_data);
  caml_stat_free(privkey_data);

  switch (error) {
  case CERTIFICATE_OK:
    break;
  case CERTIFICATE_ERROR:
    caml_raise_with_arg(*caml_named_value("ssl_exn_certificate_error"),
                        caml_copy_string(buf));
  case PRIVATE_KEY_ERROR:
    caml_raise_with_arg(*caml_named_value("ssl_exn_private_key_error"),
                        caml_copy_string(buf));
  case UNMATCHING_KEYS:
    caml_raise_constant(*caml_named_value("ssl_exn_unmatching_keys"));
  }

  CAMLreturn(Val_unit);
}

CAMLprim value ocaml_ssl_get_verify_result(value socket) {
  CAMLparam1(socket);
  int ans;
  SSL *ssl = SSL_val(socket);

  caml_release_runtime_system();
  ans = SSL_get_verify_result(ssl);
  caml_acquire_runtime_system();

  CAMLreturn(Val_int(ans));
}

CAMLprim value ocaml_ssl_get_verify_error_string(value verrn) {
  CAMLparam1(verrn);
  int errn = Int_val(verrn);
  const char *error_string;

  caml_release_runtime_system();
  error_string = X509_verify_cert_error_string(errn);
  caml_acquire_runtime_system();

  CAMLreturn(caml_copy_string(error_string));
}

CAMLprim value ocaml_ssl_digest(value vevp, value vcert) {
  CAMLparam2(vevp, vcert);
  CAMLlocal1(vdigest);
  char buf[384 / 8];
  const EVP_MD *evp;
  if (vevp == caml_hash_variant("SHA384"))
    evp = EVP_sha384();
  else if (vevp == caml_hash_variant("SHA256"))
    evp = EVP_sha256();
  else
    evp = EVP_sha1();
  size_t digest_size = EVP_MD_size(evp);
  assert(digest_size <= sizeof(buf));
  X509 *x509 = *((X509 **)Data_custom_val(vcert));
  caml_release_runtime_system();
  int status = X509_digest(x509, evp, (unsigned char *)buf, NULL);
  caml_acquire_runtime_system();
  if (0 == status) {
    ERR_error_string_n(ERR_get_error(), buf, sizeof(buf));
    caml_raise_with_arg(*caml_named_value("ssl_exn_certificate_error"),
                        caml_copy_string(buf));
  }
  vdigest = caml_alloc_string(digest_size);

  memcpy(Bytes_val(vdigest), buf, digest_size);
  CAMLreturn(vdigest);
}

CAMLprim value ocaml_ssl_get_client_verify_callback_ptr(value unit) {
  CAMLparam1(unit);
  if (Is_long(vclient_verify_callback)) {
    vclient_verify_callback = caml_alloc_shr(1, Abstract_tag);
    *((int (**)(int, X509_STORE_CTX *))Data_abstract_val(
        vclient_verify_callback)) = client_verify_callback;
    caml_register_generational_global_root(&vclient_verify_callback);
  }
  CAMLreturn(vclient_verify_callback);
}

static int client_verify_callback_verbose = 1;

CAMLprim value ocaml_ssl_set_client_verify_callback_verbose(value verbose) {
  CAMLparam1(verbose);

  client_verify_callback_verbose = Bool_val(verbose);

  CAMLreturn(Val_unit);
}

CAMLprim value ocaml_ssl_ctx_set_verify(value context, value vmode,
                                        value vcallback) {
  CAMLparam3(context, vmode, vcallback);
  SSL_CTX *ctx = Ctx_val(context);
  int mode = 0;
  value mode_tl = vmode;
  int (*callback)(int, X509_STORE_CTX *) = NULL;

  if (Is_long(vmode))
    mode = SSL_VERIFY_NONE;

  while (Is_block(mode_tl)) {
    switch (Int_val(Field(mode_tl, 0))) {
    case 0:
      mode |= SSL_VERIFY_PEER;
      break;

    case 1:
      mode |= SSL_VERIFY_FAIL_IF_NO_PEER_CERT | SSL_VERIFY_PEER;
      break;

    case 2:
      mode |= SSL_VERIFY_CLIENT_ONCE | SSL_VERIFY_PEER;
      break;

    default:
      caml_invalid_argument("mode");
    }

    mode_tl = Field(mode_tl, 1);
  }

  if (Is_block(vcallback)) {
    vcallback = Field(vcallback, 0);
    if (!Is_block(vcallback) || Tag_val(vcallback) != Abstract_tag ||
        Wosize_val(vcallback) != 1)
      caml_invalid_argument("callback");
    callback = *((int (**)(int, X509_STORE_CTX *))Data_abstract_val(vcallback));
  }

  caml_release_runtime_system();
  SSL_CTX_set_verify(ctx, mode, callback);
  caml_acquire_runtime_system();

  CAMLreturn(Val_unit);
}

CAMLprim value ocaml_ssl_ctx_set_verify_depth(value context, value vdepth) {
  CAMLparam2(context, vdepth);
  SSL_CTX *ctx = Ctx_val(context);
  int depth = Int_val(vdepth);

  if (depth < 0)
    caml_invalid_argument("depth");

  caml_release_runtime_system();
  SSL_CTX_set_verify_depth(ctx, depth);
  caml_acquire_runtime_system();

  CAMLreturn(Val_unit);
}

CAMLprim value ocaml_ssl_ctx_set_read_ahead(value context, value vyes) {
  CAMLparam2(context, vyes);
  SSL_CTX *ctx = Ctx_val(context);
  int yes = Bool_val(vyes);

  SSL_CTX_set_read_ahead(ctx, yes);

  CAMLreturn(Val_unit);
}

CAMLprim value ocaml_ssl_ctx_set_client_CA_list_from_file(value context,
                                                          value vfilename) {
  CAMLparam2(context, vfilename);
  SSL_CTX *ctx = Ctx_val(context);
  char *filename;
  STACK_OF(X509_NAME) * cert_names;
  char buf[256];

  check_c_string(vfilename, "Ssl.set_client_CA_list_from_file");
  filename = caml_stat_strdup(String_val(vfilename));

  caml_release_runtime_system();
  cert_names = SSL_load_client_CA_file(filename);
  if (cert_names != 0)
    SSL_CTX_set_client_CA_list(ctx, cert_names);
  else {
    ERR_error_string_n(ERR_get_error(), buf, sizeof(buf));
    caml_acquire_runtime_system();
    caml_stat_free(filename);
    caml_raise_with_arg(*caml_named_value("ssl_exn_certificate_error"),
                        caml_copy_string(buf));
  }
  caml_acquire_runtime_system();
  caml_stat_free(filename);

  CAMLreturn(Val_unit);
}

/* Callbacks are stored in their context, which unregisters them when freed. */
static int alpn_select_callback_index = -1;
static int password_callback_index = -1;
/* A socket's session callback and the sessions not yet given to it (see
 * "Sessions" below), freed with the socket. */
static int session_callback_index = -1;
static CRYPTO_ONCE callback_indexes_once = CRYPTO_ONCE_STATIC_INIT;

static void free_callback_root(void *parent, void *ptr, CRYPTO_EX_DATA *ad,
                               int idx, long argl, void *argp) {
  value *callback = ptr;

  if (callback == NULL)
    return;
  caml_remove_generational_global_root(callback);
  caml_stat_free(callback);
}

static void free_session_callback(void *parent, void *ptr,
                                  CRYPTO_EX_DATA *ad, int idx, long argl,
                                  void *argp);

static void init_callback_indexes(void) {
  alpn_select_callback_index =
      SSL_CTX_get_ex_new_index(0, NULL, NULL, NULL, free_callback_root);
  password_callback_index =
      SSL_CTX_get_ex_new_index(0, NULL, NULL, NULL, free_callback_root);
  session_callback_index =
      SSL_get_ex_new_index(0, NULL, NULL, NULL, free_session_callback);
}

/* Returns a root holding the callback, reused if one is already stored. */
static value *set_context_callback(SSL_CTX *ctx, const int *index,
                                   value callback) {
  value *root;

  if (!CRYPTO_THREAD_run_once(&callback_indexes_once, init_callback_indexes) ||
      *index < 0)
    caml_failwith("Ssl: could not allocate callback storage");

  root = SSL_CTX_get_ex_data(ctx, *index);
  if (root != NULL) {
    caml_modify_generational_global_root(root, callback);
    return root;
  }

  root = caml_stat_alloc(sizeof(value));
  *root = callback;
  caml_register_generational_global_root(root);
  if (!SSL_CTX_set_ex_data(ctx, *index, root)) {
    caml_remove_generational_global_root(root);
    caml_stat_free(root);
    caml_failwith("Ssl: could not store callback");
  }
  return root;
}

/* Encodes the protocols in the ALPN wire format, each prefixed by its length.
 *
 * The result must be freed with caml_stat_free. */
static unsigned char *alpn_protocol_buffer(value vprotos,
                                           unsigned int *buffer_length) {
  unsigned int total_length = 0;
  unsigned char *protocol_buffer, *position;
  value protos_tl;

  for (protos_tl = vprotos; protos_tl != Val_emptylist;
       protos_tl = Field(protos_tl, 1)) {
    mlsize_t protocol_length = caml_string_length(Field(protos_tl, 0));
    if (protocol_length == 0 || protocol_length > 255)
      caml_invalid_argument("ALPN protocol names must be 1 to 255 bytes long");
    total_length += protocol_length + 1;
    /* The ALPN extension carries the list length on 16 bits. */
    if (total_length > 65535)
      caml_invalid_argument("ALPN protocol list is too long");
  }

  protocol_buffer = caml_stat_alloc(total_length);
  position = protocol_buffer;
  for (protos_tl = vprotos; protos_tl != Val_emptylist;
       protos_tl = Field(protos_tl, 1)) {
    value protocol = Field(protos_tl, 0);
    mlsize_t protocol_length = caml_string_length(protocol);
    *position++ = protocol_length;
    memcpy(position, String_val(protocol), protocol_length);
    position += protocol_length;
  }

  *buffer_length = total_length;
  return protocol_buffer;
}

CAMLprim value ocaml_ssl_ctx_set_alpn_protos(value context, value vprotos) {
  CAMLparam2(context, vprotos);
  SSL_CTX *ctx = Ctx_val(context);
  unsigned int protocol_buffer_length;
  unsigned char *protocol_buffer =
      alpn_protocol_buffer(vprotos, &protocol_buffer_length);
  int ret;

  caml_release_runtime_system();
  ret = SSL_CTX_set_alpn_protos(ctx, protocol_buffer, protocol_buffer_length);
  caml_acquire_runtime_system();
  caml_stat_free(protocol_buffer);

  /* Unlike most OpenSSL functions, this one returns 0 on success. */
  if (ret != 0)
    caml_failwith("Ssl.set_context_alpn_protos");

  CAMLreturn(Val_unit);
}

static value build_alpn_protocol_list(const unsigned char *protocol_buffer,
                                      unsigned int len) {
  CAMLparam0();
  CAMLlocal4(protocol_list, current, tail, protocol);

  unsigned int idx = 0;
  protocol_list = Val_emptylist;

  while (idx < len) {
    unsigned int protocol_length = protocol_buffer[idx++];
    if (protocol_length > len - idx)
      break;
    protocol = caml_alloc_initialized_string(
        protocol_length, (const char *)protocol_buffer + idx);
    idx += protocol_length;

    tail = caml_alloc(2, 0);
    Store_field(tail, 0, protocol);
    Store_field(tail, 1, Val_emptylist);

    if (protocol_list == Val_emptylist)
      protocol_list = tail;
    else
      Store_field(current, 1, tail);

    current = tail;
  }

  CAMLreturn(protocol_list);
}

/* The `alpn_select_cb` function below acquires the runtime lock before calling
 * this one. Some more info in https://github.com/ocaml/ocaml/issues/11485
 *
 * OpenSSL reads `out` after the runtime lock is released again, so it must
 * point into `in` rather than into a string the GC may move. */
static int caml_alpn_select_cb(const unsigned char **out,
                               unsigned char *outlen, const unsigned char *in,
                               unsigned int inlen, value *callback) {
  CAMLparam0();
  CAMLlocal2(protocol_list, selected_protocol);
  value result;
  unsigned int idx = 0;

  protocol_list = build_alpn_protocol_list(in, inlen);
  result = caml_callback_exn(*callback, protocol_list);

  if (Is_exception_result(result))
    CAMLreturnT(int, SSL_TLSEXT_ERR_ALERT_FATAL);

  if (result == Val_none)
    CAMLreturnT(int, SSL_TLSEXT_ERR_NOACK);

  selected_protocol = Field(result, 0);
  while (idx < inlen) {
    unsigned int protocol_length = in[idx++];
    if (protocol_length > inlen - idx)
      break;
    if (protocol_length == caml_string_length(selected_protocol) &&
        memcmp(in + idx, String_val(selected_protocol), protocol_length) == 0) {
      *out = in + idx;
      *outlen = protocol_length;
      CAMLreturnT(int, SSL_TLSEXT_ERR_OK);
    }
    idx += protocol_length;
  }

  CAMLreturnT(int, SSL_TLSEXT_ERR_ALERT_FATAL);
}

static int alpn_select_cb(SSL *ssl, const unsigned char **out,
                          unsigned char *outlen, const unsigned char *in,
                          unsigned int inlen, void *arg) {
  int res;
  caml_acquire_runtime_system();
  res = caml_alpn_select_cb(out, outlen, in, inlen, (value *)arg);
  caml_release_runtime_system();

  return res;
}

CAMLprim value ocaml_ssl_ctx_set_alpn_select_callback(value context, value cb) {
  CAMLparam2(context, cb);
  SSL_CTX *ctx = Ctx_val(context);

  value *select_cb = set_context_callback(ctx, &alpn_select_callback_index, cb);

  caml_release_runtime_system();
  SSL_CTX_set_alpn_select_cb(ctx, alpn_select_cb, select_cb);
  caml_acquire_runtime_system();

  CAMLreturn(Val_unit);
}

/* A password that does not fit in `buf`, like an exception from the callback,
 * is reported to OpenSSL as a failure. */
static int pem_passwd_cb(char *buf, int size, int rwflag, void *userdata) {
  value password;
  int length = -1;

  caml_acquire_runtime_system();
  password = caml_callback_exn(*((value *)userdata), Val_bool(rwflag));
  if (!Is_exception_result(password) &&
      caml_string_length(password) <= (mlsize_t)size) {
    length = caml_string_length(password);
    memcpy(buf, String_val(password), length);
  }
  caml_release_runtime_system();

  return length;
}

CAMLprim value ocaml_ssl_ctx_set_default_passwd_cb(value context, value cb) {
  CAMLparam2(context, cb);
  SSL_CTX *ctx = Ctx_val(context);
  value *pcb = set_context_callback(ctx, &password_callback_index, cb);

  caml_release_runtime_system();
  SSL_CTX_set_default_passwd_cb(ctx, pem_passwd_cb);
  SSL_CTX_set_default_passwd_cb_userdata(ctx, pcb);
  caml_acquire_runtime_system();

  CAMLreturn(Val_unit);
}

CAMLprim value ocaml_ssl_ctx_honor_cipher_order(value context) {
  CAMLparam1(context);
  SSL_CTX *ctx = Ctx_val(context);

  SSL_CTX_set_options(ctx, SSL_OP_CIPHER_SERVER_PREFERENCE);
  CAMLreturn(Val_unit);
}

/****************************
 * Cipher-related functions *
 ****************************/

CAMLprim value ocaml_ssl_ctx_set_cipher_list(value context,
                                             value ciphers_string) {
  CAMLparam2(context, ciphers_string);
  SSL_CTX *ctx = Ctx_val(context);
  char *ciphers;

  check_c_string(ciphers_string, "Ssl.set_cipher_list");
  if (*String_val(ciphers_string) == 0)
    caml_raise_constant(*caml_named_value("ssl_exn_cipher_error"));

  ciphers = caml_stat_strdup(String_val(ciphers_string));
  caml_release_runtime_system();
  if (SSL_CTX_set_cipher_list(ctx, ciphers) != 1) {
    caml_acquire_runtime_system();
    caml_stat_free(ciphers);
    caml_raise_constant(*caml_named_value("ssl_exn_cipher_error"));
  }
  caml_acquire_runtime_system();
  caml_stat_free(ciphers);

  CAMLreturn(Val_unit);
}

CAMLprim value ocaml_ssl_disable_protocols(value context, value protocol_list) {
  CAMLparam2(context, protocol_list);
  SSL_CTX *ctx = Ctx_val(context);
  int flags = caml_convert_flag_list(protocol_list, protocol_flags);
  caml_release_runtime_system();
  SSL_CTX_set_options(ctx, flags);
  caml_acquire_runtime_system();

  CAMLreturn(Val_unit);
}

CAMLprim value ocaml_ssl_version(value socket) {
  CAMLparam1(socket);
  SSL *ssl = SSL_val(socket);
  int version;

  caml_release_runtime_system();
  version = SSL_version(ssl);
  caml_acquire_runtime_system();

  int ocaml_version = ocaml_ssl_version_of_tls_version(version);

  if (ocaml_version == -1) {
    caml_failwith("Ssl.version");
  }

  CAMLreturn(Val_int(ocaml_version));
}

#define Cipher_val(v) (*((SSL_CIPHER **)Data_abstract_val(v)))

CAMLprim value ocaml_ssl_get_current_cipher(value socket) {
  CAMLparam1(socket);
  SSL *ssl = SSL_val(socket);
  caml_release_runtime_system();
  SSL_CIPHER *cipher = (SSL_CIPHER *)SSL_get_current_cipher(ssl);
  caml_acquire_runtime_system();
  if (!cipher)
    caml_raise_constant(*caml_named_value("ssl_exn_cipher_error"));
  value vcipher = caml_alloc_shr(1, Abstract_tag);
  Cipher_val(vcipher) = cipher;
  CAMLreturn(vcipher);
}

CAMLprim value ocaml_ssl_get_cipher_description(value vcipher) {
  CAMLparam1(vcipher);
  char buf[1024];

  SSL_CIPHER *cipher = Cipher_val(vcipher);

  caml_release_runtime_system();
  SSL_CIPHER_description(cipher, buf, 1024);
  caml_acquire_runtime_system();

  CAMLreturn(caml_copy_string(buf));
}

CAMLprim value ocaml_ssl_get_cipher_name(value vcipher) {
  CAMLparam1(vcipher);
  const char *name;

  SSL_CIPHER *cipher = Cipher_val(vcipher);

  caml_release_runtime_system();
  name = SSL_CIPHER_get_name(cipher);
  caml_acquire_runtime_system();

  CAMLreturn(caml_copy_string(name));
}

CAMLprim value ocaml_ssl_get_cipher_version(value vcipher) {
  CAMLparam1(vcipher);
  const char *version;

  SSL_CIPHER *cipher = Cipher_val(vcipher);

  caml_release_runtime_system();
  version = SSL_CIPHER_get_version(cipher);
  caml_acquire_runtime_system();

  CAMLreturn(caml_copy_string(version));
}

/* Takes ownership of the parameters. */
static int set_dh_parameters(SSL_CTX *ctx, EVP_PKEY *parameters) {
  if (SSL_CTX_set0_tmp_dh_pkey(ctx, parameters) == 1)
    return 1;
  EVP_PKEY_free(parameters);
  return 0;
}

CAMLprim value ocaml_ssl_ctx_init_dh_from_file(value context,
                                               value dh_file_path) {
  CAMLparam2(context, dh_file_path);
  SSL_CTX *ctx = Ctx_val(context);
  EVP_PKEY *parameters = NULL;
  char *path;
  BIO *bio;
  int ret = 0;

  check_c_string(dh_file_path, "Ssl.init_dh_from_file");
  if (*String_val(dh_file_path) == 0)
    caml_raise_constant(*caml_named_value("ssl_exn_diffie_hellman_error"));

  path = caml_stat_strdup(String_val(dh_file_path));
  caml_release_runtime_system();
  bio = BIO_new_file(path, "r");
  if (bio != NULL) {
    parameters = PEM_read_bio_Parameters(bio, NULL);
    BIO_free(bio);
  }
  if (parameters != NULL && (EVP_PKEY_base_id(parameters) == EVP_PKEY_DH ||
                             EVP_PKEY_base_id(parameters) == EVP_PKEY_DHX))
    ret = set_dh_parameters(ctx, parameters);
  else
    EVP_PKEY_free(parameters);
  caml_acquire_runtime_system();
  caml_stat_free(path);

  if (!ret)
    caml_raise_constant(*caml_named_value("ssl_exn_diffie_hellman_error"));

  CAMLreturn(Val_unit);
}

CAMLprim value ocaml_ssl_ctx_init_ec_from_named_curve(value context,
                                                      value curve_name) {
  CAMLparam2(context, curve_name);
  SSL_CTX *ctx = Ctx_val(context);
  int nid;
  int ret;

  check_c_string(curve_name, "Ssl.init_ec_from_named_curve");

  nid = OBJ_sn2nid(String_val(curve_name));
  if (nid == NID_undef)
    caml_raise_constant(*caml_named_value("ssl_exn_ec_curve_error"));

  caml_release_runtime_system();
  ret = SSL_CTX_set1_groups(ctx, &nid, 1);
  caml_acquire_runtime_system();

  if (ret != 1)
    caml_raise_constant(*caml_named_value("ssl_exn_ec_curve_error"));

  CAMLreturn(Val_unit);
}

/*********************************
 * Certificate-related functions *
 *********************************/

#define Cert_val(v) (*((X509 **)Data_custom_val(v)))

static void finalize_cert(value block) {
  X509 *cert = Cert_val(block);
  X509_free(cert);
}

static struct custom_operations cert_ops = {
    "ocaml_ssl_cert",         finalize_cert,
    custom_compare_default,   custom_hash_default,
    custom_serialize_default, custom_deserialize_default};

CAMLprim value ocaml_ssl_read_certificate(value vfilename) {
  CAMLparam1(vfilename);
  CAMLlocal1(block);
  const char *filename = String_val(vfilename);
  X509 *cert = NULL;
  FILE *fh = NULL;
  char buf[256];

  check_c_string(vfilename, "Ssl.read_certificate");
  if ((fh = fopen(filename, "r")) == NULL)
    caml_raise_with_arg(*caml_named_value("ssl_exn_certificate_error"),
                        caml_copy_string("couldn't open certificate file"));

  caml_release_runtime_system();
  if ((PEM_read_X509(fh, &cert, 0, 0)) == NULL) {
    fclose(fh);
    ERR_error_string_n(ERR_get_error(), buf, sizeof(buf));
    caml_acquire_runtime_system();
    caml_raise_with_arg(*caml_named_value("ssl_exn_certificate_error"),
                        caml_copy_string(buf));
  }
  fclose(fh);
  caml_acquire_runtime_system();

  block = caml_alloc_custom(&cert_ops, sizeof(X509 *), 0, 1);
  Cert_val(block) = cert;
  CAMLreturn(block);
}

CAMLprim value ocaml_ssl_write_certificate(value vfilename, value certificate) {
  CAMLparam2(vfilename, certificate);
  const char *filename = String_val(vfilename);
  X509 *cert = Cert_val(certificate);
  FILE *fh = NULL;
  char buf[256];

  check_c_string(vfilename, "Ssl.write_certificate");
  if ((fh = fopen(filename, "w")) == NULL)
    caml_raise_with_arg(*caml_named_value("ssl_exn_certificate_error"),
                        caml_copy_string("couldn't open certificate file"));

  caml_release_runtime_system();
  if (PEM_write_X509(fh, cert) == 0) {
    fclose(fh);
    ERR_error_string_n(ERR_get_error(), buf, sizeof(buf));
    caml_acquire_runtime_system();
    caml_raise_with_arg(*caml_named_value("ssl_exn_certificate_error"),
                        caml_copy_string(buf));
  }
  fclose(fh);
  caml_acquire_runtime_system();

  CAMLreturn(Val_unit);
}

CAMLprim value ocaml_ssl_get_certificate(value socket) {
  CAMLparam1(socket);
  SSL *ssl = SSL_val(socket);
  char buf[256];

  caml_release_runtime_system();
  X509 *cert = SSL_get_peer_certificate(ssl);
  caml_acquire_runtime_system();

  if (!cert) {
    ERR_error_string_n(ERR_get_error(), buf, sizeof(buf));
    caml_raise_with_arg(*caml_named_value("ssl_exn_certificate_error"),
                        caml_copy_string(buf));
  }

  CAMLlocal1(block);
  block = caml_alloc_final(2, finalize_cert, 0, 1);
  (*((X509 **)Data_custom_val(block))) = cert;
  CAMLreturn(block);
}

CAMLprim value ocaml_ssl_get_issuer(value certificate) {
  CAMLparam1(certificate);
  CAMLlocal1(result);
  X509 *cert = Cert_val(certificate);

  caml_release_runtime_system();
  char *issuer = X509_NAME_oneline(X509_get_issuer_name(cert), 0, 0);
  caml_acquire_runtime_system();
  if (!issuer)
    caml_raise_not_found();

  result = caml_copy_string(issuer);
  OPENSSL_free(issuer);
  CAMLreturn(result);
}

CAMLprim value ocaml_ssl_get_subject(value certificate) {
  CAMLparam1(certificate);
  CAMLlocal1(result);
  X509 *cert = Cert_val(certificate);

  caml_release_runtime_system();
  char *subject = X509_NAME_oneline(X509_get_subject_name(cert), 0, 0);
  caml_acquire_runtime_system();
  if (subject == NULL)
    caml_raise_not_found();

  result = caml_copy_string(subject);
  OPENSSL_free(subject);
  CAMLreturn(result);
}

static value alloc_tm(struct tm *tm) {
  value res;
  res = caml_alloc_small(9, 0);
  Field(res, 0) = Val_int(tm->tm_sec);
  Field(res, 1) = Val_int(tm->tm_min);
  Field(res, 2) = Val_int(tm->tm_hour);
  Field(res, 3) = Val_int(tm->tm_mday);
  Field(res, 4) = Val_int(tm->tm_mon);
  Field(res, 5) = Val_int(tm->tm_year);
  Field(res, 6) = Val_int(tm->tm_wday);
  Field(res, 7) = Val_int(tm->tm_yday);
  Field(res, 8) = tm->tm_isdst ? Val_true : Val_false;
  return res;
}

CAMLprim value ocaml_ssl_get_start_date(value certificate) {
  CAMLparam1(certificate);
  X509 *cert = Cert_val(certificate);
  struct tm t;
  int ret;

  caml_release_runtime_system();
  ret = ASN1_TIME_to_tm(X509_get0_notBefore(cert), &t);
  caml_acquire_runtime_system();

  if (!ret)
    caml_raise_with_arg(*caml_named_value("ssl_exn_certificate_error"),
                        caml_copy_string("invalid certificate date"));

  CAMLreturn(alloc_tm(&t));
}

CAMLprim value ocaml_ssl_get_expiration_date(value certificate) {
  CAMLparam1(certificate);
  X509 *cert = Cert_val(certificate);
  struct tm t;
  int ret;

  caml_release_runtime_system();
  ret = ASN1_TIME_to_tm(X509_get0_notAfter(cert), &t);
  caml_acquire_runtime_system();

  if (!ret)
    caml_raise_with_arg(*caml_named_value("ssl_exn_certificate_error"),
                        caml_copy_string("invalid certificate date"));

  CAMLreturn(alloc_tm(&t));
}

CAMLprim value ocaml_ssl_ctx_load_verify_locations(value context, value ca_file,
                                                   value ca_path) {
  CAMLparam3(context, ca_file, ca_path);
  SSL_CTX *ctx = Ctx_val(context);
  char *CAfile = NULL;
  char *CApath = NULL;
  int ret;

  check_c_string(ca_file, "Ssl.load_verify_locations");
  check_c_string(ca_path, "Ssl.load_verify_locations");
  if (*String_val(ca_file) != 0)
    CAfile = caml_stat_strdup(String_val(ca_file));
  if (*String_val(ca_path) != 0)
    CApath = caml_stat_strdup(String_val(ca_path));

  caml_release_runtime_system();
  ret = SSL_CTX_load_verify_locations(ctx, CAfile, CApath);
  caml_acquire_runtime_system();
  if (CAfile != NULL)
    caml_stat_free(CAfile);
  if (CApath != NULL)
    caml_stat_free(CApath);

  if (ret != 1)
    caml_invalid_argument("cafile or capath");

  CAMLreturn(Val_unit);
}

CAMLprim value ocaml_ssl_ctx_set_default_verify_paths(value context) {
  CAMLparam1(context);
  int ret;
  SSL_CTX *ctx = Ctx_val(context);

  caml_release_runtime_system();
  ret = SSL_CTX_set_default_verify_paths(ctx);
  caml_acquire_runtime_system();

  CAMLreturn(Val_bool(ret));
}

/*************************
 * Operations on sockets *
 *************************/

CAMLprim value ocaml_ssl_get_file_descr(value socket) {
  CAMLparam1(socket);
  SSL *ssl = SSL_val(socket);
  int fd;

  caml_release_runtime_system();
  fd = SSL_get_fd(ssl);
  caml_acquire_runtime_system();

  CAMLreturn(Val_int(fd));
}

CAMLprim value ocaml_ssl_embed_socket(value socket_, value context) {
  CAMLparam2(socket_, context);
  CAMLlocal1(block);
#ifdef Socket_val
  SOCKET socket = Socket_val(socket_);
#else
  int socket = Int_val(socket_);
#endif
  SSL_CTX *ctx = Ctx_val(context);
  SSL *ssl;

  if (socket < 0)
    caml_raise_constant(*caml_named_value("ssl_exn_invalid_socket"));
  caml_release_runtime_system();
  ssl = SSL_new(ctx);
  if (!ssl) {
    caml_acquire_runtime_system();
    caml_raise_constant(*caml_named_value("ssl_exn_handler_error"));
  }
  SSL_set_fd(ssl, socket);
  caml_acquire_runtime_system();

  /* Allocated last: its finalizer frees whatever pointer the block holds. */
  block = caml_alloc_custom(&socket_ops, sizeof(SSL *), 0, 1);
  SSL_val(block) = ssl;

  CAMLreturn(block);
}

CAMLprim value ocaml_ssl_set_client_SNI_hostname(value socket,
                                                 value vhostname) {
  CAMLparam2(socket, vhostname);
  SSL *ssl = SSL_val(socket);
  char *hostname;
  int ret;

  check_c_string(vhostname, "Ssl.set_client_SNI_hostname");

  hostname = caml_stat_strdup(String_val(vhostname));
  caml_release_runtime_system();
  ret = SSL_set_tlsext_host_name(ssl, hostname);
  caml_acquire_runtime_system();
  caml_stat_free(hostname);

  if (ret != 1)
    caml_invalid_argument("Ssl.set_client_SNI_hostname");

  CAMLreturn(Val_unit);
}

CAMLprim value ocaml_ssl_set_alpn_protos(value socket, value vprotos) {
  CAMLparam2(socket, vprotos);
  SSL *ssl = SSL_val(socket);
  unsigned int protocol_buffer_length;
  unsigned char *protocol_buffer =
      alpn_protocol_buffer(vprotos, &protocol_buffer_length);
  int ret;

  caml_release_runtime_system();
  ret = SSL_set_alpn_protos(ssl, protocol_buffer, protocol_buffer_length);
  caml_acquire_runtime_system();
  caml_stat_free(protocol_buffer);

  /* Unlike most OpenSSL functions, this one returns 0 on success. */
  if (ret != 0)
    caml_failwith("Ssl.set_alpn_protos");

  CAMLreturn(Val_unit);
}

CAMLprim value ocaml_ssl_get_negotiated_alpn_protocol(value socket) {
  CAMLparam1(socket);
  CAMLlocal1(proto);
  SSL *ssl = SSL_val(socket);

  const unsigned char *data;
  unsigned int len;
  SSL_get0_alpn_selected(ssl, &data, &len);

  if (len == 0)
    CAMLreturn(Val_none);

  /* The selected protocol is not NUL-terminated. */
  proto = caml_alloc_initialized_string(len, (const char *)data);

  CAMLreturn(caml_alloc_some(proto));
}

/* Sessions */

#define Session_val(v) (*((SSL_SESSION **)Data_custom_val(v)))

static void finalize_session(value block) {
  /* SSL_SESSION_free(NULL) does nothing. */
  SSL_SESSION *session = Session_val(block);
  SSL_SESSION_free(session);
}

static struct custom_operations session_ops = {
    "ocaml_ssl_session",      finalize_session,
    custom_compare_default,   custom_hash_default,
    custom_serialize_default, custom_deserialize_default};

CAMLprim value ocaml_ssl_get_session(value socket) {
  CAMLparam1(socket);
  CAMLlocal1(block);
  SSL *ssl = SSL_val(socket);
  SSL_SESSION *session;

  caml_release_runtime_system();
  /* A reference of our own, released by the finalizer. */
  session = SSL_get1_session(ssl);
  caml_acquire_runtime_system();

  if (session == NULL)
    CAMLreturn(Val_none);

  block = caml_alloc_custom(&session_ops, sizeof(SSL_SESSION *), 0, 1);
  Session_val(block) = session;
  CAMLreturn(caml_alloc_some(block));
}

CAMLprim value ocaml_ssl_set_session(value socket, value session) {
  CAMLparam2(socket, session);
  SSL *ssl = SSL_val(socket);
  SSL_SESSION *sess = Session_val(session);
  int ret;

  caml_release_runtime_system();
  /* SSL_set_session does not check the connection's state: after the
   * handshake, it would replace the session of the live connection, whose
   * peer certificate would then be the session's. */
  if (!SSL_in_before(ssl))
    ret = 0;
  else
    /* SSL_set_session takes a reference of its own. */
    ret = SSL_set_session(ssl, sess);
  caml_acquire_runtime_system();

  if (ret != 1)
    caml_invalid_argument("Ssl.set_session");

  CAMLreturn(Val_unit);
}

CAMLprim value ocaml_ssl_session_reused(value socket) {
  CAMLparam1(socket);
  SSL *ssl = SSL_val(socket);
  int ret;

  caml_release_runtime_system();
  ret = SSL_session_reused(ssl);
  caml_acquire_runtime_system();

  CAMLreturn(Val_bool(ret == 1));
}

/* New sessions are given to an OCaml function, set for each socket. OpenSSL
 * makes them while it reads (TLS 1.3 tickets arrive after the handshake) or
 * during the handshake (TLS 1.2), and ocaml-ssl may call it with or without
 * the runtime lock (see Ssl.Runtime_lock). So OpenSSL's callback only queues
 * the sessions, without touching the runtime, and the OCaml side gives them
 * to the function after each call into OpenSSL (Ssl.Make). */

struct pending_session {
  SSL_SESSION *session;
  struct pending_session *next;
};

struct session_callback {
  value callback; /* a generational global root */
  struct pending_session *first, *last;
  int count; /* the sessions queued */
};

/* The sessions queued for a socket at most. A blocking SSL_read reads on
 * until application data comes, and a server could send tickets without end
 * in the meantime: past this, new sessions are dropped. OpenSSL servers send
 * two tickets after a full handshake, and one after a resumption. */
#define MAX_PENDING_SESSIONS 4

static void free_session_callback(void *parent, void *ptr,
                                  CRYPTO_EX_DATA *ad, int idx, long argl,
                                  void *argp) {
  struct session_callback *state = ptr;
  struct pending_session *p, *next;

  if (state == NULL)
    return;
  for (p = state->first; p != NULL; p = next) {
    next = p->next;
    SSL_SESSION_free(p->session);
    free(p);
  }
  /* Called from the socket's finalizer, as free_callback_root is from the
   * context's: removing a root neither allocates nor runs OCaml code. */
  caml_remove_generational_global_root(&state->callback);
  free(state);
}

/* Called by OpenSSL, maybe without the runtime lock: no OCaml here. */
static int new_session_cb(SSL *ssl, SSL_SESSION *session) {
  struct session_callback *state;
  struct pending_session *p;

  if (session_callback_index < 0)
    return 0;
  state = SSL_get_ex_data(ssl, session_callback_index);
  if (state == NULL || state->count >= MAX_PENDING_SESSIONS)
    return 0;
  p = malloc(sizeof(struct pending_session));
  if (p == NULL)
    return 0;
  /* Returning 1 keeps the reference OpenSSL took for us. */
  p->session = session;
  p->next = NULL;
  if (state->last == NULL)
    state->first = p;
  else
    state->last->next = p;
  state->last = p;
  state->count++;
  return 1;
}

CAMLprim value ocaml_ssl_set_session_callback(value socket, value callback) {
  CAMLparam2(socket, callback);
  SSL *ssl = SSL_val(socket);
  SSL_CTX *ctx = SSL_get_SSL_CTX(ssl);
  struct session_callback *state;

  if (!CRYPTO_THREAD_run_once(&callback_indexes_once, init_callback_indexes) ||
      session_callback_index < 0)
    caml_failwith("Ssl: could not allocate callback storage");

  state = SSL_get_ex_data(ssl, session_callback_index);
  if (state != NULL)
    caml_modify_generational_global_root(&state->callback, callback);
  else {
    state = malloc(sizeof(struct session_callback));
    if (state == NULL)
      caml_raise_out_of_memory();
    state->callback = callback;
    state->first = state->last = NULL;
    state->count = 0;
    caml_register_generational_global_root(&state->callback);
    if (!SSL_set_ex_data(ssl, session_callback_index, state)) {
      caml_remove_generational_global_root(&state->callback);
      free(state);
      caml_failwith("Ssl: could not store callback");
    }
  }

  /* The client side of the context's session cache, which calls
   * new_session_cb, without the internal store, which would keep every
   * session in the context. */
  caml_release_runtime_system();
  SSL_CTX_set_session_cache_mode(ctx, SSL_CTX_get_session_cache_mode(ctx) |
                                          SSL_SESS_CACHE_CLIENT |
                                          SSL_SESS_CACHE_NO_INTERNAL_STORE);
  SSL_CTX_sess_set_new_cb(ctx, new_session_cb);
  caml_acquire_runtime_system();

  CAMLreturn(Val_unit);
}

CAMLprim value ocaml_ssl_pending_sessions(value socket) {
  struct session_callback *state;

  if (session_callback_index < 0)
    return Val_false;
  state = SSL_get_ex_data(SSL_val(socket), session_callback_index);
  return Val_bool(state != NULL && state->first != NULL);
}

/* The next pending session, and the function to give it to. */
CAMLprim value ocaml_ssl_take_pending_session(value socket) {
  CAMLparam1(socket);
  CAMLlocal2(block, pair);
  struct session_callback *state;
  struct pending_session *p;

  if (session_callback_index < 0)
    CAMLreturn(Val_none);
  state = SSL_get_ex_data(SSL_val(socket), session_callback_index);
  if (state == NULL || state->first == NULL)
    CAMLreturn(Val_none);
  p = state->first;
  /* Allocate first: an exception leaves the session queued. The block is
   * empty until then, which its finalizer allows. */
  block = caml_alloc_custom(&session_ops, sizeof(SSL_SESSION *), 0, 1);
  Session_val(block) = NULL;
  pair = caml_alloc_tuple(2);
  state->first = p->next;
  if (state->first == NULL)
    state->last = NULL;
  state->count--;
  Session_val(block) = p->session;
  free(p);
  Store_field(pair, 0, state->callback);
  Store_field(pair, 1, block);
  CAMLreturn(caml_alloc_some(pair));
}

CAMLprim value ocaml_ssl_session_id(value session) {
  CAMLparam1(session);
  unsigned int len;
  const unsigned char *id = SSL_SESSION_get_id(Session_val(session), &len);
  CAMLreturn(caml_alloc_initialized_string(len, (const char *)id));
}

CAMLprim value ocaml_ssl_session_is_resumable(value session) {
  CAMLparam1(session);
  SSL_SESSION *sess = Session_val(session);
  CAMLreturn(Val_bool(SSL_SESSION_is_resumable(sess) == 1));
}

CAMLprim value ocaml_ssl_connect(value socket) {
  CAMLparam1(socket);
  int ret, err;
  SSL *ssl = SSL_val(socket);

  caml_release_runtime_system();
  ERR_clear_error();
  ret = SSL_connect(ssl);
  err = SSL_get_error(ssl, ret);
  caml_acquire_runtime_system();
  if (err != SSL_ERROR_NONE)
    caml_raise_with_arg(*caml_named_value("ssl_exn_connection_error"),
                        Val_int(err));

  CAMLreturn(Val_unit);
}

CAMLprim value ocaml_ssl_verify(value socket) {
  CAMLparam1(socket);
  SSL *ssl = SSL_val(socket);
  long ans;

  caml_release_runtime_system();
  ans = SSL_get_verify_result(ssl);
  caml_acquire_runtime_system();

  if (ans != 0) {
    if (2 <= ans && ans <= 32)
      caml_raise_with_arg(*caml_named_value("ssl_exn_verify_error"),
                          Val_int(ans - 2)); /* Not very nice, but simple */
    else
      caml_raise_with_arg(*caml_named_value("ssl_exn_verify_error"),
                          Val_int(31));
  }

  CAMLreturn(Val_unit);
}

CAMLprim value ocaml_ssl_set_hostflags(value socket, value flag_lst) {
  CAMLparam2(socket, flag_lst);
  SSL *ssl = SSL_val(socket);
  unsigned int flags = 0;

  while (Is_block(flag_lst)) {
    switch (Int_val(Field(flag_lst, 0))) {
    case 0:
      flags |= X509_CHECK_FLAG_ALWAYS_CHECK_SUBJECT;
      break;
    case 1:
      flags |= X509_CHECK_FLAG_NO_WILDCARDS;
      break;
    case 2:
      flags |= X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS;
      break;
    case 3:
      flags |= X509_CHECK_FLAG_MULTI_LABEL_WILDCARDS;
      break;
    case 4:
      flags |= X509_CHECK_FLAG_SINGLE_LABEL_SUBDOMAINS;
      break;
    default:
      caml_invalid_argument("flags");
    }
    flag_lst = Field(flag_lst, 1);
  }

  caml_release_runtime_system();
  X509_VERIFY_PARAM_set_hostflags(SSL_get0_param(ssl), flags);
  caml_acquire_runtime_system();

  CAMLreturn(Val_unit);
}

CAMLprim value ocaml_ssl_set1_host(value socket, value host) {
  CAMLparam2(socket, host);
  SSL *ssl = SSL_val(socket);
  char *hostname;
  int ret;

  check_c_string(host, "Ssl.set_host");

  hostname = caml_stat_strdup(String_val(host));
  caml_release_runtime_system();
  ret = X509_VERIFY_PARAM_set1_host(SSL_get0_param(ssl), hostname, 0);
  caml_acquire_runtime_system();
  caml_stat_free(hostname);

  if (ret != 1)
    caml_invalid_argument("Ssl.set_host");

  CAMLreturn(Val_unit);
}

CAMLprim value ocaml_ssl_set1_ip(value socket, value ip) {
  CAMLparam2(socket, ip);
  SSL *ssl = SSL_val(socket);
  char *ipval;
  int ret;

  check_c_string(ip, "Ssl.set_ip");

  ipval = caml_stat_strdup(String_val(ip));
  caml_release_runtime_system();
  ret = X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl), ipval);
  caml_acquire_runtime_system();
  caml_stat_free(ipval);

  if (ret != 1)
    caml_invalid_argument("Ssl.set_ip: invalid IP address");

  CAMLreturn(Val_unit);
}

/* Offsets are checked on the OCaml side; SSL_read and SSL_write take an int,
 * so longer requests are shortened, as a short read or write would be. */
static int io_length(value length) {
  return Long_val(length) > INT_MAX ? INT_MAX : (int)Long_val(length);
}

CAMLprim value ocaml_ssl_write(value socket, value buffer, value start,
                               value length) {
  CAMLparam2(socket, buffer);
  int ret, err;
  int buflen = io_length(length);
  char *buf;
  SSL *ssl = SSL_val(socket);

  buf = caml_stat_alloc(buflen);
  memmove(buf, (char *)Bytes_val(buffer) + Long_val(start), buflen);
  caml_release_runtime_system();
  ERR_clear_error();
  ret = SSL_write(ssl, buf, buflen);
  err = SSL_get_error(ssl, ret);
  caml_acquire_runtime_system();
  caml_stat_free(buf);

  if (err != SSL_ERROR_NONE)
    caml_raise_with_arg(*caml_named_value("ssl_exn_write_error"), Val_int(err));

  CAMLreturn(Val_int(ret));
}

CAMLprim value ocaml_ssl_write_blocking(value socket, value buffer, value start,
                                        value length) {
  CAMLparam2(socket, buffer);
  int ret;
  int buflen = io_length(length);
  char *buf = (char *)Bytes_val(buffer) + Long_val(start);
  SSL *ssl = SSL_val(socket);

  ERR_clear_error();
  ret = SSL_write(ssl, buf, buflen);
  CAMLreturn(Val_int(ret));
}

CAMLprim value ocaml_ssl_write_bigarray(value socket, value buffer, value start,
                                        value length) {
  CAMLparam2(socket, buffer);
  int ret, err;
  SSL *ssl = SSL_val(socket);
  struct caml_ba_array *ba = Caml_ba_array_val(buffer);
  char *buf = ((char *)ba->data) + Long_val(start);

  caml_release_runtime_system();
  ERR_clear_error();
  ret = SSL_write(ssl, buf, io_length(length));
  err = SSL_get_error(ssl, ret);
  caml_acquire_runtime_system();

  if (err != SSL_ERROR_NONE)
    caml_raise_with_arg(*caml_named_value("ssl_exn_write_error"), Val_int(err));

  CAMLreturn(Val_int(ret));
}

CAMLprim value ocaml_ssl_write_bigarray_blocking(value socket, value buffer,
                                                 value start, value length) {
  CAMLparam2(socket, buffer);
  int ret;
  SSL *ssl = SSL_val(socket);
  struct caml_ba_array *ba = Caml_ba_array_val(buffer);
  char *buf = ((char *)ba->data) + Long_val(start);

  ERR_clear_error();
  ret = SSL_write(ssl, buf, io_length(length));

  CAMLreturn(Val_int(ret));
}

CAMLprim value ocaml_ssl_read(value socket, value buffer, value start,
                              value length) {
  CAMLparam2(socket, buffer);
  int ret, err;
  int buflen = io_length(length);
  char *buf;
  SSL *ssl = SSL_val(socket);

  buf = caml_stat_alloc(buflen);
  caml_release_runtime_system();
  ERR_clear_error();
  ret = SSL_read(ssl, buf, buflen);
  err = SSL_get_error(ssl, ret);
  caml_acquire_runtime_system();
  if (ret > 0)
    memmove(((char *)Bytes_val(buffer)) + Long_val(start), buf, ret);
  caml_stat_free(buf);

  if (err != SSL_ERROR_NONE)
    caml_raise_with_arg(*caml_named_value("ssl_exn_read_error"), Val_int(err));

  CAMLreturn(Val_int(ret));
}

CAMLprim value ocaml_ssl_read_blocking(value socket, value buffer, value start,
                                       value length) {
  CAMLparam2(socket, buffer);
  int ret;
  int buflen = io_length(length);
  char *buf = ((char *)Bytes_val(buffer)) + Long_val(start);
  SSL *ssl = SSL_val(socket);

  ERR_clear_error();
  ret = SSL_read(ssl, buf, buflen);
  CAMLreturn(Val_int(ret));
}

CAMLprim value ocaml_ssl_read_into_bigarray(value socket, value buffer,
                                            value start, value length) {
  CAMLparam2(socket, buffer);
  int ret, err;
  struct caml_ba_array *ba = Caml_ba_array_val(buffer);
  char *buf = ((char *)ba->data) + Long_val(start);
  SSL *ssl = SSL_val(socket);

  caml_release_runtime_system();
  ERR_clear_error();
  ret = SSL_read(ssl, buf, io_length(length));
  err = SSL_get_error(ssl, ret);
  caml_acquire_runtime_system();

  if (err != SSL_ERROR_NONE)
    caml_raise_with_arg(*caml_named_value("ssl_exn_read_error"), Val_int(err));

  CAMLreturn(Val_int(ret));
}

CAMLprim value ocaml_ssl_read_into_bigarray_blocking(value socket, value buffer,
                                                     value start,
                                                     value length) {
  CAMLparam2(socket, buffer);
  int ret;
  struct caml_ba_array *ba = Caml_ba_array_val(buffer);
  char *buf = ((char *)ba->data) + Long_val(start);
  SSL *ssl = SSL_val(socket);

  ERR_clear_error();
  ret = SSL_read(ssl, buf, io_length(length));

  CAMLreturn(Val_int(ret));
}

CAMLprim value ocaml_ssl_accept(value socket) {
  CAMLparam1(socket);
  SSL *ssl = SSL_val(socket);

  int ret, err;
  caml_release_runtime_system();
  ERR_clear_error();
  ret = SSL_accept(ssl);
  err = SSL_get_error(ssl, ret);
  caml_acquire_runtime_system();
  if (err != SSL_ERROR_NONE)
    caml_raise_with_arg(*caml_named_value("ssl_exn_accept_error"),
                        Val_int(err));

  CAMLreturn(Val_unit);
}

CAMLprim value ocaml_ssl_flush(value socket) {
  CAMLparam1(socket);
  SSL *ssl = SSL_val(socket);
  BIO *bio;

  caml_release_runtime_system();
  bio = SSL_get_wbio(ssl);
  if (bio) {
    int ret = BIO_flush(bio);
    if (ret != 1) {
      caml_acquire_runtime_system();
      caml_raise_with_arg(*caml_named_value("ssl_exn_flush_error"),
                          Val_bool(BIO_should_retry(bio)));
    };
  }
  caml_acquire_runtime_system();

  CAMLreturn(Val_unit);
}

CAMLprim value ocaml_ssl_flush_blocking(value socket) {
  CAMLparam1(socket);
  SSL *ssl = SSL_val(socket);
  int ret = 0;
  BIO *bio;

  bio = SSL_get_wbio(ssl);
  if (bio) {
    ret = BIO_flush(bio);
    /* From https://www.openssl.org/docs/man1.1.1/man3/BIO_flush.html:
     *
     *   RETURN VALUES
     *
     *   BIO_flush() returns 1 for success and 0 or -1 for failure.
     */
    if (ret != 1 && BIO_should_retry(bio))
      /* We return `-2` as a special return value (BIO_flush can only return
       * -1 <= ret <= 1) to signal to OCaml, without allocating, that the
       *  operation should be retried.
       */
      ret = -2;
  }

  CAMLreturn(Val_int(ret));
}

CAMLprim value ocaml_ssl_shutdown(value socket) {
  CAMLparam1(socket);
  SSL *ssl = SSL_val(socket);
  int ret;

  caml_release_runtime_system();
  ERR_clear_error();
  ret = SSL_shutdown(ssl);
  caml_acquire_runtime_system();
  switch (ret) {
  case 0:
  case 1:
    /* close(SSL_get_fd(SSL_val(socket))); */
    CAMLreturn(Val_int(ret));
  default:
    ret = SSL_get_error(ssl, ret);
    caml_raise_with_arg(*caml_named_value("ssl_exn_connection_error"),
                        Val_int(ret));
  }
}

CAMLprim value ocaml_ssl_shutdown_blocking(value socket) {
  CAMLparam1(socket);
  SSL *ssl = SSL_val(socket);
  int ret;

  ERR_clear_error();
  ret = SSL_shutdown(ssl);
  CAMLreturn(Val_int(ret));
}

/* ======================================================== */
/*
   T.F.:
   Here, we steal the client_verify_callback function from
   netkit-telnet-ssl-0.17.24+0.1/libtelnet/ssl.c

   From the original file header:

   The modifications to support SSLeay were done by Tim Hudson
   tjh@mincom.oz.au

   You can do whatever you like with these patches except pretend that
   you wrote them.

   Email ssl-users-request@mincom.oz.au to get instructions on how to
   join the mailing list that discusses SSLeay and also these patches.
   */

#define ONELINE_NAME(X) X509_NAME_oneline(X, 0, 0)

/* Quick translation ... */
#ifndef VERIFY_ERR_UNABLE_TO_GET_ISSUER
#define VERIFY_ERR_UNABLE_TO_GET_ISSUER X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT
#endif
#ifndef VERIFY_ERR_DEPTH_ZERO_SELF_SIGNED_CERT
#define VERIFY_ERR_DEPTH_ZERO_SELF_SIGNED_CERT                                 \
  X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT
#endif
#ifndef VERIFY_OK
#define VERIFY_OK X509_V_OK
#endif
#ifndef VERIFY_ERR_UNABLE_TO_GET_ISSUER
#define VERIFY_ERR_UNABLE_TO_GET_ISSUER X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT
#endif

/* Need to think about this mapping in terms of what the real
 * equivalent of this actually is.
 */
#ifndef VERIFY_ROOT_OK
#define VERIFY_ROOT_OK VERIFY_OK
#endif

static int client_verify_callback(int ok, X509_STORE_CTX *ctx) {
  char *subject, *issuer;
  int depth, error;
  char *xs;

  depth = X509_STORE_CTX_get_error_depth(ctx);
  error = X509_STORE_CTX_get_error(ctx);
  xs = (char *)X509_STORE_CTX_get_current_cert(ctx);

  subject = issuer = NULL;

  /* First thing is to have a meaningful name for the current
   * certificate that is being verified ... and if we cannot
   * determine that then something is seriously wrong!
   */
  subject = (char *)ONELINE_NAME(X509_get_subject_name((X509 *)xs));
  if (subject == NULL) {
    ERR_print_errors_fp(stderr);
    ok = 0;
    goto return_time;
  }
  issuer = (char *)ONELINE_NAME(X509_get_issuer_name((X509 *)xs));
  if (issuer == NULL) {
    ERR_print_errors_fp(stderr);
    ok = 0;
    goto return_time;
  }

  /* If the user wants us to be chatty about things then this
   * is a good time to wizz the certificate chain past quickly :-)
   */
  if (client_verify_callback_verbose) {
    fprintf(stderr, "Certificate[%d] subject=%s\n", depth, subject);
    fprintf(stderr, "Certificate[%d] issuer =%s\n", depth, issuer);
    fflush(stderr);
  }

  /* If the server is using a self signed certificate then
   * we need to decide if that is good enough for us to
   * accept ...
   */
  if (error == VERIFY_ERR_DEPTH_ZERO_SELF_SIGNED_CERT) {
    if (1) {
      /* Make 100% sure that in secure more we drop the
       * connection if the server does not have a
       * real certificate!
       */
      if (client_verify_callback_verbose) {
        fprintf(stderr, "SSL: rejecting connection - server has a self-signed "
                        "certificate\n");
        fflush(stderr);
      }

      /* Sometimes it is really handy to be able to debug things
       * and still get a connection!
       */
      ok = 0;
      goto return_time;
    } else {
      ok = 1;
      goto return_time;
    }
  }

  /* If we have any form of error in secure mode we reject the connection. */
  if (!((error == VERIFY_OK) || (error == VERIFY_ROOT_OK))) {
    if (1) {
      if (client_verify_callback_verbose) {
        fprintf(stderr, "SSL: rejecting connection - error=%d\n", error);
        if (error == VERIFY_ERR_UNABLE_TO_GET_ISSUER) {
          fprintf(stderr, "unknown issuer: %s\n", issuer);
        } else {
          ERR_print_errors_fp(stderr);
        }
        fflush(stderr);
      }
      ok = 0;
      goto return_time;
    } else {
      /* Be nice and display a lot more meaningful stuff
       * so that we know which issuer is unknown no matter
       * what the callers options are ...
       */
      if (error == VERIFY_ERR_UNABLE_TO_GET_ISSUER &&
          client_verify_callback_verbose) {
        fprintf(stderr, "SSL: unknown issuer: %s\n", issuer);
        fflush(stderr);
      }
    }
  }

return_time:

  /* Clean up things. */
  OPENSSL_free(subject);
  OPENSSL_free(issuer);

  return ok;
}
