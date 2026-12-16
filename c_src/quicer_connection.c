/*--------------------------------------------------------------------
Copyright (c) 2021-2026 EMQ Technologies Co., Ltd. All Rights Reserved.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
-------------------------------------------------------------------*/
#include "quicer_connection.h"
#include "quicer_config.h"
#include "quicer_ctx.h"
#include "quicer_dgram.h"
#include "quicer_tls.h"
#include <assert.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <unistd.h>

extern QuicerRegistrationCTX G_r_ctx;
extern pthread_mutex_t GRegLock;

#if defined(DEBUG) && !defined(QUICER_LOGGING_STDOUT)
extern inline void
EncodeHexBuffer(uint8_t *Buffer, uint8_t BufferLen, char *HexString);
#endif

static QUIC_STATUS
handle_connection_event_connected(QuicerConnCTX *c_ctx,
                                  QUIC_CONNECTION_EVENT *Event);

static QUIC_STATUS handle_connection_event_shutdown_initiated_by_transport(
    QuicerConnCTX *c_ctx, QUIC_CONNECTION_EVENT *Event);

static QUIC_STATUS handle_connection_event_shutdown_initiated_by_peer(
    QuicerConnCTX *c_ctx, QUIC_CONNECTION_EVENT *Event);

static QUIC_STATUS
handle_connection_event_shutdown_complete(QuicerConnCTX *c_ctx,
                                          QUIC_CONNECTION_EVENT *Event);

static QUIC_STATUS
handle_connection_event_local_address_changed(QuicerConnCTX *c_ctx,
                                              QUIC_CONNECTION_EVENT *Event);

static QUIC_STATUS
handle_connection_event_peer_address_changed(QuicerConnCTX *c_ctx,
                                             QUIC_CONNECTION_EVENT *Event);

static QUIC_STATUS handle_connection_event_peer_stream_started(
    QuicerConnCTX *c_ctx, QUIC_CONNECTION_EVENT *Event, void *stream_callback);

static QUIC_STATUS
handle_connection_event_streams_available(QuicerConnCTX *c_ctx,
                                          QUIC_CONNECTION_EVENT *Event);

static QUIC_STATUS
handle_connection_event_peer_needs_streams(QuicerConnCTX *c_ctx,
                                           QUIC_CONNECTION_EVENT *Event);

static QUIC_STATUS
handle_connection_event_ideal_processor_changed(QuicerConnCTX *c_ctx,
                                                QUIC_CONNECTION_EVENT *Event);

static QUIC_STATUS
handle_connection_event_datagram_state_changed(QuicerConnCTX *c_ctx,
                                               QUIC_CONNECTION_EVENT *Event);

static QUIC_STATUS
handle_connection_event_datagram_received(QuicerConnCTX *c_ctx,
                                          QUIC_CONNECTION_EVENT *Event);

static QUIC_STATUS handle_connection_event_datagram_send_state_changed(
    QuicerConnCTX *c_ctx, QUIC_CONNECTION_EVENT *Event);

static QUIC_STATUS
handle_connection_event_resumed(QuicerConnCTX *c_ctx,
                                QUIC_CONNECTION_EVENT *Event);

static QUIC_STATUS handle_connection_event_resumption_ticket_received(
    QuicerConnCTX *c_ctx, QUIC_CONNECTION_EVENT *Event);

static QUIC_STATUS handle_connection_event_peer_certificate_received(
    QuicerConnCTX *c_ctx, QUIC_CONNECTION_EVENT *Event);

static void put_conn_handles(ErlNifEnv *env, ERL_NIF_TERM conn_handles);

static void safe_dump_conn_tls_secrets(QuicerConnCTX *c_ctx);

BOOLEAN
parse_registration(ErlNifEnv *env,
                   ERL_NIF_TERM options,
                   QuicerRegistrationCTX **r_ctx);

ERL_NIF_TERM parse_conn_local_address(ErlNifEnv *env,
                                      ERL_NIF_TERM eoptions,
                                      QuicerConnCTX *c_ctx);

ERL_NIF_TERM parse_conn_resume_ticket(ErlNifEnv *env,
                                      ERL_NIF_TERM eoptions,
                                      QuicerConnCTX *c_ctx);

ERL_NIF_TERM parse_conn_disable_1rtt_encryption(ErlNifEnv *env,
                                                ERL_NIF_TERM eoptions,
                                                QuicerConnCTX *c_ctx);

ERL_NIF_TERM parse_conn_event_mask(ErlNifEnv *env,
                                   ERL_NIF_TERM eoptions,
                                   QuicerConnCTX *c_ctx);

QUIC_STATUS selected_owner_unreachable(QuicerStreamCTX *s_ctx);

int
send_to_conn_owner(QuicerConnCTX *c_ctx, ERL_NIF_TERM report)
{
  enif_mutex_lock(c_ctx->lock);
  int sent = c_ctx->owner && enif_send(NULL, &c_ctx->owner->Pid, NULL, report);
  enif_mutex_unlock(c_ctx->lock);
  return sent;
}

static BOOLEAN
conn_event_enabled(QuicerConnCTX *c_ctx, uint32_t mask)
{
  enif_mutex_lock(c_ctx->lock);
  BOOLEAN enabled = (c_ctx->event_mask & mask) != 0;
  enif_mutex_unlock(c_ctx->lock);
  return enabled;
}

ERL_NIF_TERM
peercert1(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[])
{
  CXPLAT_FRE_ASSERT(1 == argc);
  ERL_NIF_TERM ctx = argv[0];
  ERL_NIF_TERM res = ATOM_UNDEFINED;
  void *q_ctx;
  QuicerConnCTX *c_ctx;
  QuicerStreamCTX *s_ctx = NULL;

  if (enif_get_resource(env, ctx, ctx_stream_t, &q_ctx))
    {
      s_ctx = (QuicerStreamCTX *)q_ctx;
      if (!LOCAL_REFCNT(get_stream_handle(s_ctx)))
        {
          return ERROR_TUPLE_2(ATOM_CLOSED);
        }
      c_ctx = s_ctx->c_ctx;
    }
  else if (enif_get_resource(env, ctx, ctx_connection_t, &q_ctx))
    {
      c_ctx = (QuicerConnCTX *)q_ctx;
    }
  else
    {
      return ERROR_TUPLE_2(ATOM_BADARG);
    }

  if (!c_ctx || !LOCAL_REFCNT(get_conn_handle(c_ctx)))
    {
      res = ERROR_TUPLE_2(ATOM_CLOSED);
      goto exit_stream;
    }

  assert(c_ctx);
  enif_mutex_lock(c_ctx->lock);
  if (!c_ctx->peer_cert)
    {
      res = ERROR_TUPLE_2(ATOM_NO_PEERCERT);
      goto exit;
    }

  res = SUCCESS(x509_cert_to_ebinary(env, c_ctx->peer_cert));

exit:
  enif_mutex_unlock(c_ctx->lock);
  LOCAL_REFCNT(put_conn_handle(c_ctx));
exit_stream:
  if (s_ctx)
    {
      LOCAL_REFCNT(put_stream_handle(s_ctx));
    }
  return res;
}

void
dump_sslkeylogfile(_In_z_ const char *FileName,
                   _In_ QUIC_TLS_SECRETS TlsSecrets)
{
  FILE *File = NULL;
#ifdef _WIN32
  if (fopen_s(&File, FileName, "ab"))
    {
      printf("Failed to open sslkeylogfile %s\n", FileName);
      return;
    }
#else
  File = fopen(FileName, "ab");
#endif

  if (File == NULL)
    {
      printf("Failed to open sslkeylogfile %s\n", FileName);
      return;
    }
  if (fseek(File, 0, SEEK_END) == 0 && ftell(File) == 0)
    {
      fprintf(File, "# TLS 1.3 secrets log file\n");
    }
  char
      ClientRandomBuffer[(2 * sizeof(((QUIC_TLS_SECRETS *)NULL)->ClientRandom))
                         + 1]
      = { 0 };
  char TempHexBuffer[(2 * QUIC_TLS_SECRETS_MAX_SECRET_LEN) + 1] = { 0 };
  if (TlsSecrets.IsSet.ClientRandom)
    {
      EncodeHexBuffer(TlsSecrets.ClientRandom,
                      (uint8_t)sizeof(TlsSecrets.ClientRandom),
                      ClientRandomBuffer);
    }

  if (TlsSecrets.IsSet.ClientEarlyTrafficSecret)
    {
      EncodeHexBuffer(TlsSecrets.ClientEarlyTrafficSecret,
                      TlsSecrets.SecretLength,
                      TempHexBuffer);
      fprintf(File,
              "CLIENT_EARLY_TRAFFIC_SECRET %s %s\n",
              ClientRandomBuffer,
              TempHexBuffer);
    }

  if (TlsSecrets.IsSet.ClientHandshakeTrafficSecret)
    {
      EncodeHexBuffer(TlsSecrets.ClientHandshakeTrafficSecret,
                      TlsSecrets.SecretLength,
                      TempHexBuffer);
      fprintf(File,
              "CLIENT_HANDSHAKE_TRAFFIC_SECRET %s %s\n",
              ClientRandomBuffer,
              TempHexBuffer);
    }

  if (TlsSecrets.IsSet.ServerHandshakeTrafficSecret)
    {
      EncodeHexBuffer(TlsSecrets.ServerHandshakeTrafficSecret,
                      TlsSecrets.SecretLength,
                      TempHexBuffer);
      fprintf(File,
              "SERVER_HANDSHAKE_TRAFFIC_SECRET %s %s\n",
              ClientRandomBuffer,
              TempHexBuffer);
    }

  if (TlsSecrets.IsSet.ClientTrafficSecret0)
    {
      EncodeHexBuffer(TlsSecrets.ClientTrafficSecret0,
                      TlsSecrets.SecretLength,
                      TempHexBuffer);
      fprintf(File,
              "CLIENT_TRAFFIC_SECRET_0 %s %s\n",
              ClientRandomBuffer,
              TempHexBuffer);
    }

  if (TlsSecrets.IsSet.ServerTrafficSecret0)
    {
      EncodeHexBuffer(TlsSecrets.ServerTrafficSecret0,
                      TlsSecrets.SecretLength,
                      TempHexBuffer);
      fprintf(File,
              "SERVER_TRAFFIC_SECRET_0 %s %s\n",
              ClientRandomBuffer,
              TempHexBuffer);
    }

  fflush(File);
  fclose(File);
}

static void
safe_dump_conn_tls_secrets(QuicerConnCTX *c_ctx)
{
  // Only called by serialized connection callbacks: MsQuic's writes to the
  // TLS buffer cannot overlap this copy. The mutex protects pointer
  // publication.
  char *filename = NULL;
  QUIC_TLS_SECRETS secrets;
  enif_mutex_lock(c_ctx->lock);
  if (c_ctx->TlsSecrets && c_ctx->ssl_keylogfile)
    {
      secrets = *c_ctx->TlsSecrets;
      filename = c_ctx->ssl_keylogfile;
      c_ctx->ssl_keylogfile = NULL;
    }
  enif_mutex_unlock(c_ctx->lock);
  if (filename)
    {
      dump_sslkeylogfile(filename, secrets);
      CXPLAT_FREE(filename, QUICER_TRACE);
    }
}

// Assign registration for c_ctx
// 1. use `quic_registration` option if set, otherwise use global registration
// 2. take the registration handle for resource management
// 3. link c_ctx to r_ctx for resource management
// return FALSE for invalid quic_registration or the registration handle is
// closed
static BOOLEAN
assign_registration(ErlNifEnv *env,
                    ERL_NIF_TERM eoptions,
                    QuicerConnCTX *c_ctx)
{

  QuicerRegistrationCTX *r_ctx = NULL;
  if (!parse_registration(env, eoptions, &r_ctx))
    {
      return FALSE;
    }

  r_ctx = r_ctx ? r_ctx : &G_r_ctx;

  if (!get_reg_handle(r_ctx))
    {
      return FALSE;
    }
  // Retain the parent privately until setup is ready for enumeration.
  c_ctx->r_ctx = r_ctx;
  return TRUE;
}
//
// The clients's callback for connection events from MsQuic.
//
_IRQL_requires_max_(DISPATCH_LEVEL)
    _Function_class_(QUIC_CONNECTION_CALLBACK) QUIC_STATUS QUIC_API
    ClientConnectionCallback(_In_ HQUIC Connection,
                             _In_opt_ void *Context,
                             _Inout_ QUIC_CONNECTION_EVENT *Event)
{
  QuicerConnCTX *c_ctx = (QuicerConnCTX *)Context;
  ErlNifEnv *env = c_ctx->env;
  BOOLEAN is_destroy = FALSE;
  QUIC_STATUS status = QUIC_STATUS_SUCCESS;

  // Connecion Handle must match unless NULL (closed)
  assert(Connection == c_ctx->Connection || NULL == c_ctx->Connection);

  if (Connection == NULL)
    {
      return status;
    }

  TP_CB_3(event, (uintptr_t)Connection, Event->Type);

  switch (Event->Type)
    {
    case QUIC_CONNECTION_EVENT_CONNECTED:
      //
      // The handshake has completed for the connection.
      //
      // A monitor is automatically removed when it triggers or when the
      // resource is deallocated.
      status = handle_connection_event_connected(c_ctx, Event);
      break;
    case QUIC_CONNECTION_EVENT_PEER_STREAM_STARTED:
      //
      // The peer has started/created a new stream. The app MUST set the
      // callback handler before returning.
      //
      status = handle_connection_event_peer_stream_started(
          c_ctx, Event, ClientStreamCallback);
      break;
    case QUIC_CONNECTION_EVENT_SHUTDOWN_INITIATED_BY_TRANSPORT:
      //
      // The connection has been shut down by the transport. Generally, this
      // is the expected way for the connection to shut down with this
      // protocol, since we let idle timeout kill the connection.
      //
      status = handle_connection_event_shutdown_initiated_by_transport(c_ctx,
                                                                       Event);
      break;
    case QUIC_CONNECTION_EVENT_SHUTDOWN_INITIATED_BY_PEER:
      //
      // The connection was explicitly shut down by the peer.
      //
      status
          = handle_connection_event_shutdown_initiated_by_peer(c_ctx, Event);
      break;
    case QUIC_CONNECTION_EVENT_SHUTDOWN_COMPLETE:
      //
      // The connection has completed the shutdown process and is ready to be
      // safely cleaned up.
      //
      // @see async_connect3
      status = handle_connection_event_shutdown_complete(c_ctx, Event);
      is_destroy = TRUE;
      break;

    case QUIC_CONNECTION_EVENT_PEER_ADDRESS_CHANGED:
      status = handle_connection_event_peer_address_changed(c_ctx, Event);
      break;
    case QUIC_CONNECTION_EVENT_LOCAL_ADDRESS_CHANGED:
      status = handle_connection_event_local_address_changed(c_ctx, Event);
      break;
    case QUIC_CONNECTION_EVENT_STREAMS_AVAILABLE:
      status = handle_connection_event_streams_available(c_ctx, Event);
      break;
    case QUIC_CONNECTION_EVENT_PEER_NEEDS_STREAMS:
      status = handle_connection_event_peer_needs_streams(c_ctx, Event);
      break;
    case QUIC_CONNECTION_EVENT_RESUMPTION_TICKET_RECEIVED:
      //
      // A resumption ticket (also called New Session Ticket or NST) was
      // received from the server.
      //
      //
      // The client wants to recv new session ticket in the mailbox
      status
          = handle_connection_event_resumption_ticket_received(c_ctx, Event);
      break;
    case QUIC_CONNECTION_EVENT_PEER_CERTIFICATE_RECEIVED:
      status = handle_connection_event_peer_certificate_received(c_ctx, Event);
      break;

    case QUIC_CONNECTION_EVENT_DATAGRAM_STATE_CHANGED:
      status = handle_connection_event_datagram_state_changed(c_ctx, Event);
      break;
    case QUIC_CONNECTION_EVENT_DATAGRAM_SEND_STATE_CHANGED:
      status
          = handle_connection_event_datagram_send_state_changed(c_ctx, Event);
      break;
    case QUIC_CONNECTION_EVENT_DATAGRAM_RECEIVED:
      status = handle_connection_event_datagram_received(c_ctx, Event);
      break;
    case QUIC_CONNECTION_EVENT_IDEAL_PROCESSOR_CHANGED:
      status = handle_connection_event_ideal_processor_changed(c_ctx, Event);
    default:
      break;
    }
  enif_clear_env(env);

  if (is_destroy)
    {
      safe_dump_conn_tls_secrets(c_ctx);
      enif_mutex_lock(c_ctx->lock);
      c_ctx->is_closed = TRUE; // client shutdown completed
      c_ctx->is_startable = FALSE;
      c_ctx->is_shutdown_complete = TRUE;
      enif_mutex_unlock(c_ctx->lock);

      CXPLAT_DBG_ASSERT(c_ctx->Connection);
      // just for safty
      if (c_ctx->Connection)
        {
          put_conn_handle(c_ctx);
        }
    }
  return status;
}

QUIC_STATUS
ServerConnectionCallback(HQUIC Connection,
                         void *Context,
                         QUIC_CONNECTION_EVENT *Event)
{
  QuicerConnCTX *c_ctx = (QuicerConnCTX *)Context;
  ErlNifEnv *env = c_ctx->env;
  BOOLEAN is_destroy = FALSE;
  QUIC_STATUS status = QUIC_STATUS_SUCCESS;

  // Connecion Handle must match unless NULL (closed)
  assert(Connection == c_ctx->Connection || NULL == c_ctx->Connection);

  if (Connection == NULL)
    {
      return status;
    }

  TP_CB_3(event, (uintptr_t)Connection, Event->Type);

  // dbg("server connection event: %d", Event->Type);

  switch (Event->Type)
    {
    case QUIC_CONNECTION_EVENT_CONNECTED:
      //
      // The handshake has completed for the connection.
      //
      status = handle_connection_event_connected(c_ctx, Event);
      break;
    case QUIC_CONNECTION_EVENT_SHUTDOWN_INITIATED_BY_TRANSPORT:
      //
      // The connection has been shut down by the transport. Generally, this
      // is the expected way for the connection to shut down with this
      // protocol, since we let idle timeout kill the connection.
      //
      status = handle_connection_event_shutdown_initiated_by_transport(c_ctx,
                                                                       Event);
      break;
    case QUIC_CONNECTION_EVENT_SHUTDOWN_INITIATED_BY_PEER:
      //
      // The connection was explicitly shut down by the peer.
      //
      status
          = handle_connection_event_shutdown_initiated_by_peer(c_ctx, Event);
      break;
    case QUIC_CONNECTION_EVENT_SHUTDOWN_COMPLETE:
      //
      // The connection has completed the shutdown process and is ready to be
      // safely cleaned up.
      //
      status = handle_connection_event_shutdown_complete(c_ctx, Event);
      is_destroy = TRUE;
      break;
    case QUIC_CONNECTION_EVENT_PEER_STREAM_STARTED:
      //
      // The peer has started/created a new stream. The app MUST set the
      // callback handler before returning.
      //
      status = handle_connection_event_peer_stream_started(
          c_ctx, Event, (void *)ServerStreamCallback);
      break;
    case QUIC_CONNECTION_EVENT_RESUMED:
      //
      // The connection succeeded in doing a TLS resumption of a previous
      // connection's session.
      //
      status = handle_connection_event_resumed(c_ctx, Event);
      break;
    case QUIC_CONNECTION_EVENT_DATAGRAM_STATE_CHANGED:
      status = handle_connection_event_datagram_state_changed(c_ctx, Event);
      break;
    case QUIC_CONNECTION_EVENT_DATAGRAM_SEND_STATE_CHANGED:
      status
          = handle_connection_event_datagram_send_state_changed(c_ctx, Event);
      break;
    case QUIC_CONNECTION_EVENT_DATAGRAM_RECEIVED:
      status = handle_connection_event_datagram_received(c_ctx, Event);
      break;
    case QUIC_CONNECTION_EVENT_PEER_ADDRESS_CHANGED:
      status = handle_connection_event_peer_address_changed(c_ctx, Event);
      break;
    case QUIC_CONNECTION_EVENT_LOCAL_ADDRESS_CHANGED:
      status = handle_connection_event_local_address_changed(c_ctx, Event);
      break;
    case QUIC_CONNECTION_EVENT_STREAMS_AVAILABLE:
      status = handle_connection_event_streams_available(c_ctx, Event);
      break;
    case QUIC_CONNECTION_EVENT_PEER_NEEDS_STREAMS:
      status = handle_connection_event_peer_needs_streams(c_ctx, Event);
      break;
    case QUIC_CONNECTION_EVENT_PEER_CERTIFICATE_RECEIVED:
      status = handle_connection_event_peer_certificate_received(c_ctx, Event);
      break;
    default:
      break;
    }
  enif_clear_env(env);

  if (is_destroy)
    {
      safe_dump_conn_tls_secrets(c_ctx);
      enif_mutex_lock(c_ctx->lock);
      c_ctx->is_closed = TRUE;
      c_ctx->is_shutdown_complete = TRUE;
      enif_mutex_unlock(c_ctx->lock);

      put_conn_handle(c_ctx);
    }
  return status;
}

/*
** Open connection handle only
** Set ownership but no monitoring.
*/
ERL_NIF_TERM
open_connectionX(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[])
{
  QUIC_STATUS Status = QUIC_STATUS_SUCCESS;
  ERL_NIF_TERM eHandle;
  ERL_NIF_TERM res = ERROR_TUPLE_2(ATOM_ERROR_INTERNAL_ERROR);
  QuicerRegistrationCTX *r_ctx = NULL;
  ERL_NIF_TERM options = argc == 1 ? argv[0] : enif_make_new_map(env);
  BOOLEAN has_call_ref = FALSE;

  if (argc == 1)
    {
      // with validate quic_registration arg
      if (!parse_registration(env, options, &r_ctx))
        {
          return ERROR_TUPLE_2(ATOM_QUIC_REGISTRATION);
        }
    }

  // If r_ctx is unset, default to use global registration
  if (!r_ctx)
    {
      r_ctx = &G_r_ctx;
    }

  if (!get_reg_handle(r_ctx))
    {
      return ERROR_TUPLE_2(ATOM_QUIC_REGISTRATION);
    }

  QuicerConnCTX *c_ctx = init_c_ctx();

  if (!c_ctx)
    {
      put_reg_handle(r_ctx);
      return ERROR_TUPLE_2(ATOM_ERROR_NOT_ENOUGH_MEMORY);
    }

  c_ctx->owner = AcceptorAlloc();
  if (!c_ctx->owner)
    {
      res = ERROR_TUPLE_2(ATOM_ERROR_NOT_ENOUGH_MEMORY);
      put_reg_handle(r_ctx);
      goto exit;
    }

  if (!enif_self(env, &(c_ctx->owner->Pid)))
    {
      res = ERROR_TUPLE_2(ATOM_BAD_PID);
      put_reg_handle(r_ctx);
      goto exit;
    }

  c_ctx->is_startable = TRUE;
  // Transfer the acquired registration reference to the connection.
  c_ctx->r_ctx = r_ctx;

  enif_mutex_lock(r_ctx->lock);
  if (!r_ctx->Registration)
    {
      res = ERROR_TUPLE_2(ATOM_QUIC_REGISTRATION);
      enif_mutex_unlock(r_ctx->lock);
      goto exit;
    }

  has_call_ref = get_conn_handle(c_ctx);
  CXPLAT_FRE_ASSERT(has_call_ref);
  Status = MsQuic->ConnectionOpen(r_ctx->Registration,
                                  ClientConnectionCallback,
                                  c_ctx,
                                  &(c_ctx->Connection));
  enif_mutex_unlock(r_ctx->lock);

  if (QUIC_FAILED(Status))
    {
      res = ERROR_TUPLE_2(ATOM_STATUS(Status));
      goto exit;
    }

  if (!IS_SAME_TERM(ATOM_OK,
                    (res = parse_conn_resume_ticket(env, options, c_ctx))))
    {
      goto exit;
    }

  enif_mutex_lock(c_ctx->lock);
  if (c_ctx->is_shutdown_complete)
    {
      res = ERROR_TUPLE_2(ATOM_CLOSED);
    }
  else
    {
      CONN_LINK_REGISTRATION(c_ctx, r_ctx);
      eHandle = enif_make_resource(env, c_ctx);
      res = SUCCESS(eHandle);
    }
  enif_mutex_unlock(c_ctx->lock);
  put_conn_handle(c_ctx);
  return res;

exit:
  if (c_ctx->Connection)
    {
      enif_mutex_lock(c_ctx->lock);
      c_ctx->is_startable = FALSE;
      // Pre-mark shutdown-complete so the SHUTDOWN_COMPLETE handler
      // suppresses the owner notification: the caller already received
      // the error return.
      c_ctx->is_shutdown_complete = TRUE;
      enif_mutex_unlock(c_ctx->lock);
      MsQuic->ConnectionShutdown(
          c_ctx->Connection, QUIC_CONNECTION_SHUTDOWN_FLAG_SILENT, 0);
    }
  else
    {
      put_conn_handle(c_ctx);
    }
  if (has_call_ref)
    {
      put_conn_handle(c_ctx);
    }
  return res;
}

ERL_NIF_TERM
async_connect3(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[])
{
  QUIC_STATUS Status;
  CXPLAT_FRE_ASSERT(argc == 3);
  ERL_NIF_TERM ehost = argv[0];
  ERL_NIF_TERM eport = argv[1];
  ERL_NIF_TERM eoptions = argv[2];
  ERL_NIF_TERM eHandle = ATOM_UNDEFINED;
  // If we get it is internal logic error
  ERL_NIF_TERM res = ERROR_TUPLE_2(ATOM_ERROR_INTERNAL_ERROR);

  QuicerConnCTX *c_ctx = NULL;
  QuicerRegistrationCTX *r_ctx = NULL;
  BOOLEAN is_reuse_handle = FALSE;
  BOOLEAN is_locked = FALSE;
  BOOLEAN has_call_ref = FALSE;

  int port = 0;
  char host[256] = { 0 };

  HQUIC Registration = NULL;

  // Check Port
  if (!enif_get_int(env, eport, &port) && port > 0)
    {
      return ERROR_TUPLE_2(ATOM_BADARG);
    }

  // Check host
  if (enif_get_string(env, ehost, host, 256, ERL_NIF_LATIN1) <= 0)
    {
      return ERROR_TUPLE_2(ATOM_BADARG);
    }

  // Check option 'handle' for opened connection
  if (enif_get_map_value(env, eoptions, ATOM_HANDLE, &eHandle))
    {
      /* Reuse c_ctx from existing connection handle */
      if (enif_get_resource(env, eHandle, ctx_connection_t, (void **)&c_ctx))
        {
          if (!get_conn_handle(c_ctx))
            {
              return ERROR_TUPLE_2(ATOM_CLOSED);
            }
          has_call_ref = TRUE;
          enif_mutex_lock(c_ctx->lock);
          is_locked = TRUE;
          if (!c_ctx->is_startable)
            {
              res = ERROR_TUPLE_2(c_ctx->is_closed ? ATOM_CLOSED
                                                   : ATOM_ERROR_INVALID_STATE);
              goto Exit;
            }
          if (!c_ctx->Connection || !c_ctx->owner || !c_ctx->r_ctx)
            {
              res = ERROR_TUPLE_2(ATOM_ERROR_INVALID_STATE);
              goto Exit;
            }
          // Claim this one-shot start while holding the mutex. The call
          // reference keeps the connection and its registration alive.
          c_ctx->is_startable = FALSE;
          r_ctx = c_ctx->r_ctx;
          is_reuse_handle = TRUE;
        }
      else
        {
          return ERROR_TUPLE_2(ATOM_PARAM_ERROR);
        }
    }
  else
    {
      /* Alloc new c_ctx */
      CXPLAT_FRE_ASSERT(!is_reuse_handle);
      CXPLAT_FRE_ASSERT(!c_ctx);
      CXPLAT_FRE_ASSERT(!r_ctx);

      c_ctx = init_c_ctx();
      if (!c_ctx)
        {
          return ERROR_TUPLE_2(ATOM_ERROR_NOT_ENOUGH_MEMORY);
        }

      // Get Reg for c_ctx, quic_registration is optional

      if (!assign_registration(env, eoptions, c_ctx))
        {
          c_ctx->r_ctx = NULL;
          put_conn_handle(c_ctx);
          return ERROR_TUPLE_2(ATOM_QUIC_REGISTRATION);
        }
      CXPLAT_DBG_ASSERT(c_ctx->r_ctx);
      r_ctx = c_ctx->r_ctx;

      if ((c_ctx->owner = AcceptorAlloc()) == NULL)
        {
          put_conn_handle(c_ctx);
          return ERROR_TUPLE_2(ATOM_ERROR_NOT_ENOUGH_MEMORY);
        }

      // set owner
      if (!enif_self(env, &(c_ctx->owner->Pid)))
        {
          put_conn_handle(c_ctx);
          return ERROR_TUPLE_2(ATOM_BAD_PID);
        }
    }

  CXPLAT_FRE_ASSERT(r_ctx);
  CXPLAT_FRE_ASSERT(c_ctx);

  Registration = r_ctx->Registration;
  CXPLAT_DBG_ASSERT(Registration);
  CXPLAT_DBG_ASSERT(c_ctx->owner);

  // Allocate config_ctx for client connection
  // @TODO client config handle should be reused if needed.
  if (NULL == (c_ctx->config_ctx = init_config_ctx()))
    {
      res = ERROR_TUPLE_2(ATOM_ERROR_NOT_ENOUGH_MEMORY);
      goto Error;
    }

  ERL_NIF_TERM is_custom_verify = ATOM_FALSE;
  if (enif_get_map_value(env, eoptions, ATOM_CUSTOM_VERIFY, &is_custom_verify)
      && IS_SAME_TERM(ATOM_TRUE, is_custom_verify))
    {
      c_ctx->custom_verify = TRUE;
    }
  else
    {
      c_ctx->custom_verify = FALSE;
    }
  // Convert eoptions to Configuration
  ERL_NIF_TERM estatus = ClientLoadConfiguration(
      env, &eoptions, Registration, &(c_ctx->config_ctx->Configuration));

  if (!IS_SAME_TERM(ATOM_OK, estatus))
    {
      res = ERROR_TUPLE_2(estatus);
      goto Error;
    }

  // Open Connection if not reused
  if (!is_reuse_handle)
    {
      // ConnectionOpen publishes the callback. Keep a separate call
      // reference until setup returns, even if shutdown completes meanwhile.
      has_call_ref = get_conn_handle(c_ctx);
      CXPLAT_FRE_ASSERT(has_call_ref);
      if (QUIC_FAILED(Status = MsQuic->ConnectionOpen(Registration,
                                                      ClientConnectionCallback,
                                                      c_ctx,
                                                      &(c_ctx->Connection))))
        {
          assert(c_ctx->Connection == NULL);
          res = ERROR_TUPLE_2(ATOM_CONN_OPEN_ERROR);
          goto Error;
        }
      else
        {
          res = parse_conn_resume_ticket(env, eoptions, c_ctx);
          // we could only lock it after resume ticket is set
          enif_mutex_lock(c_ctx->lock);
          is_locked = TRUE;
          if (c_ctx->is_shutdown_complete)
            {
              res = ERROR_TUPLE_2(ATOM_CLOSED);
              goto Exit;
            }
          if (!IS_SAME_TERM(ATOM_OK, res))
            {
              goto Error;
            }
        }
    }
  c_ctx->is_closed = FALSE; // connection opened.
  // SetParam may wait for the connection worker, whose callbacks take this
  // mutex. The call pin keeps native/configuration state alive while unlocked.
  enif_mutex_unlock(c_ctx->lock);
  is_locked = FALSE;

  // optional set sslkeylogfile
  parse_sslkeylogfile_option(env, eoptions, c_ctx);

  if (!IS_SAME_TERM(ATOM_OK,
                    (res = parse_conn_local_address(env, eoptions, c_ctx))))
    {
      goto Error;
    }

  if (!IS_SAME_TERM(
          ATOM_OK,
          (res = parse_conn_disable_1rtt_encryption(env, eoptions, c_ctx))))
    {
      goto Error;
    }

  enif_mutex_lock(c_ctx->lock);
  is_locked = TRUE;
  if (c_ctx->is_shutdown_complete)
    {
      res = ERROR_TUPLE_2(ATOM_CLOSED);
      goto Exit;
    }
  if (!IS_SAME_TERM(ATOM_OK,
                    (res = parse_conn_event_mask(env, eoptions, c_ctx))))
    {
      goto Error;
    }

  // @TODO client async_connect_3 should able to take a config_ctx as
  // input ERL TERM so that we don't need to call ClientLoadConfiguration
  assert(!c_ctx->is_closed && c_ctx->Connection);

  assert(c_ctx->owner);

  // Monitor owner before start, so we don't need to race with callbacks
  // after start the connection
  //
  if (!c_ctx->is_monitored
      && 0
             == enif_monitor_process(
                 env, c_ctx, &c_ctx->owner->Pid, &c_ctx->owner_mon))
    {
      c_ctx->is_monitored = TRUE;
    }

  // c_ctx->lock should be taken to prevent parallel access from callback as
  // work trigged by starting of the connection.
  if (QUIC_FAILED(Status
                  = MsQuic->ConnectionStart(c_ctx->Connection,
                                            c_ctx->config_ctx->Configuration,
                                            QUIC_ADDRESS_FAMILY_UNSPEC,
                                            host,
                                            port)))
    {
      // A synchronous start failure does not close the native handle.
      // Keep it and the owner valid for outstanding callers and callbacks.
      res = ERROR_TUPLE_2(ATOM_CONN_START_ERROR);
      TP_NIF_3(start_fail, (uintptr_t)(c_ctx->Connection), Status);
      goto Error;
    }

  if (!is_reuse_handle)
    {
      CONN_LINK_REGISTRATION(c_ctx, r_ctx);
    }
  eHandle = enif_make_resource(env, c_ctx);
  res = SUCCESS(eHandle);
  goto Exit;

Error:
  if (!is_locked)
    {
      enif_mutex_lock(c_ctx->lock);
      is_locked = TRUE;
    }
  c_ctx->is_closed = TRUE;
  c_ctx->is_startable = FALSE;
  // Mark shutdown-complete before calling ConnectionShutdown so the
  // SHUTDOWN_COMPLETE handler suppresses the owner notification for a
  // connection that was never successfully started.
  c_ctx->is_shutdown_complete = TRUE;
  enif_mutex_unlock(c_ctx->lock);
  is_locked = FALSE;
  if (c_ctx->Connection)
    {
      // Shutdown completion alone releases the lifecycle reference. It may
      // already be queued by another caller or registration shutdown; never
      // also release that reference here. Pre-start streams must drain too.
      MsQuic->ConnectionShutdown(
          c_ctx->Connection, QUIC_CONNECTION_SHUTDOWN_FLAG_SILENT, 0);
    }
  else
    {
      // No native handle/callback owns the initial reference yet.
      put_conn_handle(c_ctx);
    }

Exit:
  if (is_locked)
    {
      enif_mutex_unlock(c_ctx->lock);
    }
  if (has_call_ref)
    {
      put_conn_handle(c_ctx);
    }
  return res;
}

ERL_NIF_TERM
async_accept2(ErlNifEnv *env,
              __unused_parm__ int argc,
              const ERL_NIF_TERM argv[])
{
  ERL_NIF_TERM listener = argv[0];
  // @NOTE: since 0.2, we ignore argv[1]
  QuicerListenerCTX *l_ctx = NULL;
  if (!enif_get_resource(env, listener, ctx_listener_t, (void **)&l_ctx))
    {
      return ERROR_TUPLE_2(ATOM_BADARG);
    }

  ACCEPTOR *acceptor = AcceptorAlloc();
  if (!acceptor)
    {
      return ERROR_TUPLE_2(ATOM_ERROR_NOT_ENOUGH_MEMORY);
    }

  if (!enif_self(env, &(acceptor->Pid)))
    {
      AcceptorDestroy(acceptor);
      return ERROR_TUPLE_2(ATOM_BAD_PID);
    }

  if (!get_listener_handle(l_ctx))
    {
      AcceptorDestroy(acceptor);
      return ERROR_TUPLE_2(ATOM_CLOSED);
    }
  enif_mutex_lock(l_ctx->lock);
  ERL_NIF_TERM result = ERROR_TUPLE_2(ATOM_CLOSED);
  if (!l_ctx->is_closed)
    {
      AcceptorEnqueue(l_ctx->acceptor_queue, acceptor);
      acceptor = NULL;
      result = SUCCESS(listener);
    }
  enif_mutex_unlock(l_ctx->lock);
  AcceptorDestroy(acceptor);
  put_listener_handle(l_ctx);
  return result;
}

ERL_NIF_TERM
shutdown_connection3(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[])
{
  QuicerConnCTX *c_ctx;
  uint32_t flags = 0;
  ErlNifUInt64 app_errcode = 0;
  CXPLAT_FRE_ASSERT(3 == argc);
  if (!enif_get_resource(env, argv[0], ctx_connection_t, (void **)&c_ctx))
    {
      return ERROR_TUPLE_2(ATOM_BADARG);
    }

  if (!enif_get_uint(env, argv[1], &flags))
    {
      return ERROR_TUPLE_2(ATOM_BADARG);
    }

  if (!enif_get_uint64(env, argv[2], &app_errcode))
    {
      return ERROR_TUPLE_2(ATOM_BADARG);
    }

  if (get_conn_handle(c_ctx))
    {
      MsQuic->ConnectionShutdown(c_ctx->Connection, flags, app_errcode);
      put_conn_handle(c_ctx);
      return ATOM_OK;
    }
  else
    {
      return ERROR_TUPLE_2(ATOM_CLOSED);
    }
}

ERL_NIF_TERM
sockname1(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[])
{
  void *q_ctx;
  HQUIC Handle = NULL;
  uint32_t Param;
  QUIC_STATUS Status;
  QUIC_ADDR addr;
  uint32_t addrSize = sizeof(addr);

  CXPLAT_FRE_ASSERT(1 == argc);

  if (enif_get_resource(env, argv[0], ctx_connection_t, &q_ctx))
    {
      QuicerConnCTX *c_ctx = (QuicerConnCTX *)q_ctx;
      if (!get_conn_handle(c_ctx))
        {
          return ERROR_TUPLE_2(ATOM_CLOSED);
        }
      Handle = c_ctx->Connection;
      Param = QUIC_PARAM_CONN_LOCAL_ADDRESS;
      Status = MsQuic->GetParam(Handle, Param, &addrSize, &addr);
      put_conn_handle(c_ctx);
    }
  else if (enif_get_resource(env, argv[0], ctx_listener_t, &q_ctx))
    {
      QuicerListenerCTX *l_ctx = (QuicerListenerCTX *)q_ctx;
      if (!get_listener_handle(l_ctx))
        {
          return ERROR_TUPLE_2(ATOM_CLOSED);
        }
      Handle = l_ctx->Listener;
      Param = QUIC_PARAM_LISTENER_LOCAL_ADDRESS;
      Status = MsQuic->GetParam(Handle, Param, &addrSize, &addr);
      put_listener_handle(l_ctx);
    }
  else
    {
      return ERROR_TUPLE_2(ATOM_BADARG);
    }

  if (QUIC_FAILED(Status))
    {
      return ERROR_TUPLE_2(ATOM_STATUS(Status));
    }
  return SUCCESS(addr2eterm(env, &addr));
}

ERL_NIF_TERM
addr2eterm(ErlNifEnv *env, QUIC_ADDR *addr)
{
  if (addr->Ip.sa_family == QUIC_ADDRESS_FAMILY_INET6)
    {
      uint16_t *ip = (uint16_t *)&addr->Ipv6.sin6_addr;
      return enif_make_tuple2(
          env,
          enif_make_tuple8(env,
                           enif_make_int(env, ntohs(ip[0])),
                           enif_make_int(env, ntohs(ip[1])),
                           enif_make_int(env, ntohs(ip[2])),
                           enif_make_int(env, ntohs(ip[3])),
                           enif_make_int(env, ntohs(ip[4])),
                           enif_make_int(env, ntohs(ip[5])),
                           enif_make_int(env, ntohs(ip[6])),
                           enif_make_int(env, ntohs(ip[7]))),
          enif_make_int(env, ntohs(addr->Ipv6.sin6_port)));
    }
  else
    {
      uint8_t *ip = (uint8_t *)&addr->Ipv4.sin_addr.s_addr;
      return enif_make_tuple2(env,
                              enif_make_tuple4(env,
                                               enif_make_int(env, ip[0]),
                                               enif_make_int(env, ip[1]),
                                               enif_make_int(env, ip[2]),
                                               enif_make_int(env, ip[3])),
                              enif_make_int(env, ntohs(addr->Ipv4.sin_port)));
    }
}

ERL_NIF_TERM
get_conn_rid1(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[])
{
  QuicerConnCTX *c_ctx;
  if (1 != argc)
    {
      return ERROR_TUPLE_2(ATOM_BADARG);
    }

  if (!enif_get_resource(env, argv[0], ctx_connection_t, (void **)&c_ctx))
    {
      return ERROR_TUPLE_2(ATOM_BADARG);
    }

  // Preserve the diagnostic API's zero identity after native release, without
  // racing the finalizer's handle clearing. No native pointer is read
  // unpinned.
  unsigned long rid = 0;
  if (get_conn_handle(c_ctx))
    {
      rid = (unsigned long)c_ctx->Connection;
      put_conn_handle(c_ctx);
    }
  return SUCCESS(enif_make_ulong(env, rid));
}

QUIC_STATUS
continue_connection_handshake(QuicerConnCTX *c_ctx)
{
  QuicerConfigCTX *config = get_conn_config(c_ctx);
  if (!config)
    {
      return QUIC_STATUS_INVALID_STATE;
    }
  QUIC_STATUS Status = MsQuic->ConnectionSetConfiguration(
      c_ctx->Connection, config->Configuration);
  put_config_handle(config);
  return Status;
}

ERL_NIF_TERM
async_handshake_X(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[])

{
  QuicerConnCTX *c_ctx;
  QUIC_STATUS Status = QUIC_STATUS_SUCCESS;
  ERL_NIF_TERM res = ATOM_OK;
  CXPLAT_FRE_ASSERT(argc == 1 || argc == 2);
  ERL_NIF_TERM econn = argv[0];

  QUIC_SETTINGS Settings = { 0 };
  ERL_NIF_TERM active_val = ATOM_TRUE;

  if (!enif_get_resource(env, econn, ctx_connection_t, (void **)&c_ctx))
    {
      return ERROR_TUPLE_2(ATOM_BADARG);
    }

  if (!get_conn_handle(c_ctx))
    {
      return ERROR_TUPLE_2(ATOM_CLOSED);
    }

  TP_NIF_3(start, (uintptr_t)c_ctx->Connection, 0);

  if (argc > 1)
    {
      ERL_NIF_TERM econn_opts = argv[1];
      // Set parm active is optional
      enif_get_map_value(
          env, econn_opts, ATOM_QUIC_STREAM_OPTS_ACTIVE, &active_val);

      if (!create_settings(env, &econn_opts, &Settings))
        {
          res = ERROR_TUPLE_2(ATOM_PARAM_ERROR);
          goto exit;
        }

      enif_mutex_lock(c_ctx->lock);
      BOOLEAN mode_set = set_owner_recv_mode(c_ctx->owner, env, active_val);
      enif_mutex_unlock(c_ctx->lock);
      if (!mode_set)
        {
          res = ERROR_TUPLE_2(ATOM_BADARG);
          goto exit;
        }

      // Apply connection owners' option overrides
      if (QUIC_FAILED(Status = MsQuic->SetParam(c_ctx->Connection,
                                                QUIC_PARAM_CONN_SETTINGS,
                                                sizeof(QUIC_SETTINGS),
                                                &Settings)))
        {
          res = ERROR_TUPLE_2(ATOM_STATUS(Status));
          goto exit;
        }
    }

  if (QUIC_FAILED(Status = continue_connection_handshake(c_ctx)))
    {
      res = ERROR_TUPLE_2(ATOM_STATUS(Status));
    }
exit:
  put_conn_handle(c_ctx);
  return res;
}

/* handle conn connected event and deliver the message to the conn owner
   {quic, connected, connection_handle(), #{ is_resumed := boolean()
                                            , alpns = binary() | undefined
                                         }}
*/
static QUIC_STATUS
handle_connection_event_connected(QuicerConnCTX *c_ctx,
                                  __unused_parm__ QUIC_CONNECTION_EVENT *Event)
{
  assert(QUIC_CONNECTION_EVENT_CONNECTED == Event->Type);
  assert(c_ctx->Connection);

  // A monitor is automatically removed when it triggers or when the
  // resource is deallocated.
  enif_mutex_lock(c_ctx->lock);
  if ((!c_ctx->is_monitored)
      && 0
             == enif_monitor_process(
                 NULL, c_ctx, &c_ctx->owner->Pid, &c_ctx->owner_mon))
    {
      c_ctx->is_monitored = TRUE;
    }
  enif_mutex_unlock(c_ctx->lock);

  ERL_NIF_TERM ConnHandle = enif_make_resource(c_ctx->env, c_ctx);

  uint8_t alpn_size = Event->CONNECTED.NegotiatedAlpnLength;
  const uint8_t *alpn_buff = Event->CONNECTED.NegotiatedAlpn;
  ERL_NIF_TERM ealpns;

  if (alpn_size > 0 && alpn_buff)
    {
      CxPlatCopyMemory(enif_make_new_binary(c_ctx->env, alpn_size, &ealpns),
                       alpn_buff,
                       alpn_size);
    }
  else
    {
      ealpns = ATOM_UNDEFINED;
    }

  ERL_NIF_TERM props_name[] = { ATOM_IS_RESUMED, ATOM_ALPNS };
  ERL_NIF_TERM props_value[]
      = { ATOM_BOOLEAN(Event->CONNECTED.SessionResumed), ealpns };

  ERL_NIF_TERM report = make_event_with_props(
      c_ctx->env, ATOM_CONNECTED, ConnHandle, props_name, props_value, 2);

  // Client&Server Dump SSL Key Log File
  safe_dump_conn_tls_secrets(c_ctx);

  // testing this, just unblock acceptor
  // should pick a 'acceptor' here?
  if (!send_to_conn_owner(c_ctx, report))
    {
      return QUIC_STATUS_UNREACHABLE;
    }
  // @TODO make it configurable
  MsQuic->ConnectionSendResumptionTicket(
      c_ctx->Connection, QUIC_SEND_RESUMPTION_FLAG_NONE, 0, NULL);

  return QUIC_STATUS_SUCCESS;
}

static QUIC_STATUS
handle_connection_event_shutdown_initiated_by_transport(
    QuicerConnCTX *c_ctx, QUIC_CONNECTION_EVENT *Event)
{
  assert(QUIC_CONNECTION_EVENT_SHUTDOWN_INITIATED_BY_TRANSPORT == Event->Type);
  assert(c_ctx->Connection);
  ErlNifEnv *env = c_ctx->env;

  ERL_NIF_TERM props_name[] = { ATOM_STATUS, ATOM_ERROR };
  ERL_NIF_TERM props_value[] = {
    ATOM_STATUS(Event->SHUTDOWN_INITIATED_BY_TRANSPORT.Status),
    enif_make_uint64(env, Event->SHUTDOWN_INITIATED_BY_TRANSPORT.ErrorCode),
  };

  ERL_NIF_TERM report = make_event_with_props(env,
                                              ATOM_TRANS_SHUTDOWN,
                                              enif_make_resource(env, c_ctx),
                                              props_name,
                                              props_value,
                                              2);
  send_to_conn_owner(c_ctx, report);
  return QUIC_STATUS_SUCCESS;
}

static QUIC_STATUS
handle_connection_event_shutdown_initiated_by_peer(
    QuicerConnCTX *c_ctx, QUIC_CONNECTION_EVENT *Event)
{
  assert(QUIC_CONNECTION_EVENT_SHUTDOWN_INITIATED_BY_PEER == Event->Type);
  assert(c_ctx->Connection);
  ErlNifEnv *env = c_ctx->env;
  ERL_NIF_TERM report = make_event(
      env,
      ATOM_SHUTDOWN,
      enif_make_resource(env, c_ctx),
      enif_make_uint64(env, Event->SHUTDOWN_INITIATED_BY_PEER.ErrorCode));
  send_to_conn_owner(c_ctx, report);
  return QUIC_STATUS_SUCCESS;
}

static QUIC_STATUS
handle_connection_event_shutdown_complete(QuicerConnCTX *c_ctx,
                                          QUIC_CONNECTION_EVENT *Event)
{
  // For Server Only
  assert(QUIC_CONNECTION_EVENT_SHUTDOWN_COMPLETE == Event->Type);
  assert(c_ctx->acceptor_queue);
  ACCEPTOR *acc = NULL;
  ErlNifEnv *env = c_ctx->env;
  // Close acceptor admission before draining: an admitted accept either
  // enqueues before this point or returns closed.
  enif_mutex_lock(c_ctx->lock);
  BOOLEAN was_shutdown_complete = c_ctx->is_shutdown_complete;
  c_ctx->is_shutdown_complete = TRUE;
  enif_mutex_unlock(c_ctx->lock);
  TP_CB_3(shutdown_complete,
          (uintptr_t)c_ctx->Connection,
          Event->SHUTDOWN_COMPLETE.AppCloseInProgress);

  ERL_NIF_TERM report = ATOM_UNDEFINED;
  // Suppress the owner notification if the connection was never successfully
  // started (e.g., ConnectionStart failed synchronously and the error path
  // pre-marked is_shutdown_complete). The caller already knows the start
  // failed; a second {quic, closed, ...} would be a spurious event.
  if (!was_shutdown_complete)
    {
      ERL_NIF_TERM props_name[] = { ATOM_IS_HANDSHAKE_COMPLETED,
                                    ATOM_IS_PEER_ACKED,
                                    ATOM_IS_APP_CLOSING };
      ERL_NIF_TERM props_value[]
          = { ATOM_BOOLEAN(Event->SHUTDOWN_COMPLETE.HandshakeCompleted),
              ATOM_BOOLEAN(Event->SHUTDOWN_COMPLETE.PeerAcknowledgedShutdown),
              ATOM_BOOLEAN(Event->SHUTDOWN_COMPLETE.AppCloseInProgress) };

      report = make_event_with_props(env,
                                     ATOM_CLOSED,
                                     enif_make_resource(env, c_ctx),
                                     props_name,
                                     props_value,
                                     3);

      send_to_conn_owner(c_ctx, report);
    }
  //
  // Now inform the stream acceptors
  //
  assert(c_ctx->acceptor_queue);
  while ((acc = AcceptorDequeue(c_ctx->acceptor_queue)))
    {
      TP_CB_3(acceptor_bye, (uintptr_t)c_ctx->Connection, 0);
      report = make_event(env, ATOM_CLOSED, ATOM_UNDEFINED, ATOM_UNDEFINED);
      enif_send(NULL, &acc->Pid, NULL, report);
      AcceptorDestroy(acc);
    }
  return QUIC_STATUS_SUCCESS;
}

static QUIC_STATUS
handle_connection_event_local_address_changed(QuicerConnCTX *c_ctx,
                                              QUIC_CONNECTION_EVENT *Event)
{
  assert(QUIC_CONNECTION_EVENT_LOCAL_ADDRESS_CHANGED == Event->Type);
  assert(c_ctx->Connection);
  ErlNifEnv *env = c_ctx->env;
  QUIC_ADDR_STR addrStr = { 0 };
  QuicAddrToString(Event->LOCAL_ADDRESS_CHANGED.Address, &addrStr);
  ERL_NIF_TERM report
      = make_event(env,
                   ATOM_LOCAL_ADDRESS_CHANGED,
                   enif_make_resource(env, c_ctx),
                   enif_make_string(env, addrStr.Address, ERL_NIF_LATIN1));
  send_to_conn_owner(c_ctx, report);
  return QUIC_STATUS_SUCCESS;
}

static QUIC_STATUS
handle_connection_event_peer_address_changed(QuicerConnCTX *c_ctx,
                                             QUIC_CONNECTION_EVENT *Event)
{
  assert(QUIC_CONNECTION_EVENT_PEER_ADDRESS_CHANGED == Event->Type);
  assert(c_ctx->Connection);
  ErlNifEnv *env = c_ctx->env;
  QUIC_ADDR_STR addrStr = { 0 };
  QuicAddrToString(Event->PEER_ADDRESS_CHANGED.Address, &addrStr);
  ERL_NIF_TERM report
      = make_event(env,
                   ATOM_PEER_ADDRESS_CHANGED,
                   enif_make_resource(env, c_ctx),
                   enif_make_string(env, addrStr.Address, ERL_NIF_LATIN1));
  send_to_conn_owner(c_ctx, report);
  return QUIC_STATUS_SUCCESS;
}

static QUIC_STATUS
handle_connection_event_peer_stream_started(QuicerConnCTX *c_ctx,
                                            QUIC_CONNECTION_EVENT *Event,
                                            void *stream_callback)

{
  assert(QUIC_CONNECTION_EVENT_PEER_STREAM_STARTED == Event->Type);
  assert(c_ctx->Connection);
  ErlNifEnv *env = c_ctx->env;
  ErlNifPid *acc_pid = NULL;

  BOOLEAN is_orphan = FALSE;

  if (!get_conn_handle(c_ctx))
    {
      return QUIC_STATUS_UNREACHABLE;
    }

  QuicerStreamCTX *s_ctx = init_s_ctx();
  if (!s_ctx)
    {
      put_conn_handle(c_ctx);
      return QUIC_STATUS_OUT_OF_MEMORY;
    }

  s_ctx->c_ctx = c_ctx;
  s_ctx->eHandle = enif_make_resource(s_ctx->imm_env, s_ctx);

  // @TODO Generally, we rely on outer caller to clean the env,
  // or we should clean the env in this function.
  env = s_ctx->env;
  s_ctx->Stream = Event->PEER_STREAM_STARTED.Stream;

  ACCEPTOR *acc = AcceptorDequeue(c_ctx->acceptor_queue);

  if (!acc)
    {
      // If we don't have available acceptor waiting,
      // fallback to the connection owner
      TP_CB_3(no_acceptor, (uintptr_t)c_ctx->Connection, 0);
      is_orphan = TRUE;
      acc = AcceptorAlloc();
      if (!acc)
        {
          return selected_owner_unreachable(s_ctx);
        }
      // We must copy here, otherwise it will become double free
      // for Stream and Connection
      enif_mutex_lock(c_ctx->lock);
      CxPlatCopyMemory(acc, c_ctx->owner, sizeof(ACCEPTOR));
      enif_mutex_unlock(c_ctx->lock);

      // We set it to passive and let new owner set it to active after handoff
      // but that will buffer more in msquic stack and hit control limit.
      acc->active = ACCEPTOR_RECV_MODE_PASSIVE;
    }
  else
    {
      TP_CB_3(acceptor_available, (uintptr_t)c_ctx->Connection, 0);
    }

  assert(acc);
  acc_pid = &(acc->Pid);

  s_ctx->owner = acc;

  cache_stream_id(s_ctx);

  ERL_NIF_TERM props_name[] = { ATOM_FLAGS, ATOM_IS_ORPHAN };
  ERL_NIF_TERM props_value[]
      = { enif_make_uint(env, Event->PEER_STREAM_STARTED.Flags),
          ATOM_BOOLEAN(is_orphan) };
  ERL_NIF_TERM eHandle = enif_make_copy(env, s_ctx->eHandle);

  ERL_NIF_TERM report = make_event_with_props(
      env, ATOM_NEW_STREAM, eHandle, props_name, props_value, 2);
  // Delivery publishes the resource. Serialize monitor/callback setup with
  // ownership transfer by any recipient of that term.
  enif_mutex_lock(s_ctx->lock);
  if (!enif_send(NULL, acc_pid, NULL, report))
    {
      if (is_orphan)
        {
          enif_mutex_unlock(s_ctx->lock);
          return selected_owner_unreachable(s_ctx);
        }
      else
        {
          TP_CB_3(acceptor_down_fallback, (uintptr_t)c_ctx->Connection, 0);
          // Lets try the the connection owner
          //
          // Destroy this dead acceptor
          AcceptorDestroy(acc);
          // Set is_orphan to true, connection owner takeover
          props_value[1] = ATOM_TRUE;

          acc = AcceptorAlloc();
          s_ctx->owner = acc;
          if (!acc)
            {
              enif_mutex_unlock(s_ctx->lock);
              return selected_owner_unreachable(s_ctx);
            }
          enif_mutex_lock(c_ctx->lock);
          CxPlatCopyMemory(acc, c_ctx->owner, sizeof(ACCEPTOR));
          enif_mutex_unlock(c_ctx->lock);
          // this is our protocol
          acc->active = ACCEPTOR_RECV_MODE_PASSIVE;
          acc_pid = &(acc->Pid);

          report = make_event_with_props(
              env, ATOM_NEW_STREAM, eHandle, props_name, props_value, 2);
          if (!enif_send(NULL, acc_pid, NULL, report))
            {
              enif_mutex_unlock(s_ctx->lock);
              return selected_owner_unreachable(s_ctx);
            }
        }
    }

  int mon_res
      = enif_monitor_process(NULL, s_ctx, acc_pid, &(s_ctx->owner_mon));
  CXPLAT_FRE_ASSERTMSG(mon_res >= 0, "stream down callback must be defined!");
  if (mon_res == 0)
    {
      s_ctx->is_monitored = TRUE;
    }

  s_ctx->is_closed = FALSE;
  CXPLAT_FRE_ASSERTMSG(s_ctx, "s_ctx must be validate");
  MsQuic->SetCallbackHandler(
      Event->PEER_STREAM_STARTED.Stream, stream_callback, s_ctx);
  enif_mutex_unlock(s_ctx->lock);
  if (mon_res > 0)
    {
      // The resource has escaped; native rejection would invalidate a
      // handle another process may already be using. Accept, then shut down
      // through the normal callback/refcount protocol instead.
      if (QUIC_FAILED(
              MsQuic->StreamShutdown(Event->PEER_STREAM_STARTED.Stream,
                                     QUIC_STREAM_SHUTDOWN_FLAG_ABORT
                                         | QUIC_STREAM_SHUTDOWN_FLAG_IMMEDIATE,
                                     0)))
        {
          MsQuic->ConnectionShutdown(
              c_ctx->Connection, QUIC_CONNECTION_SHUTDOWN_FLAG_SILENT, 0);
        }
    }
  return QUIC_STATUS_SUCCESS;
}

static QUIC_STATUS
handle_connection_event_streams_available(QuicerConnCTX *c_ctx,
                                          QUIC_CONNECTION_EVENT *Event)
{
  assert(QUIC_CONNECTION_EVENT_STREAMS_AVAILABLE == Event->Type);
  assert(c_ctx->Connection);
  ErlNifEnv *env = c_ctx->env;

  if (conn_event_enabled(c_ctx,
                         QUICER_CONNECTION_EVENT_MASK_NO_STREAMS_AVAILABLE))
    {
      TP_CB_3(streams_available, (uintptr_t)c_ctx->Connection, 0);
      return QUIC_STATUS_SUCCESS;
    }
  else
    {
      TP_CB_3(streams_available, (uintptr_t)c_ctx->Connection, 1);
    }
  ERL_NIF_TERM props_name[] = { ATOM_BIDI_STREAMS, ATOM_UNIDI_STREAMS };
  ERL_NIF_TERM props_value[]
      = { enif_make_uint64(env, Event->STREAMS_AVAILABLE.BidirectionalCount),
          enif_make_uint64(env,
                           Event->STREAMS_AVAILABLE.UnidirectionalCount) };

  ERL_NIF_TERM report = make_event_with_props(env,
                                              ATOM_STREAMS_AVAILABLE,
                                              enif_make_resource(env, c_ctx),
                                              props_name,
                                              props_value,
                                              2);
  send_to_conn_owner(c_ctx, report);
  return QUIC_STATUS_SUCCESS;
}

static QUIC_STATUS
handle_connection_event_peer_needs_streams(
    QuicerConnCTX *c_ctx, __unused_parm__ QUIC_CONNECTION_EVENT *Event)
{
  assert(QUIC_CONNECTION_EVENT_PEER_NEEDS_STREAMS == Event->Type);
  assert(c_ctx->Connection);
  ErlNifEnv *env = c_ctx->env;
  ERL_NIF_TERM report = make_event(env,
                                   ATOM_PEER_NEEDS_STREAMS,
                                   enif_make_resource(env, c_ctx),
                                   Event->PEER_NEEDS_STREAMS.Bidirectional
                                       ? ATOM_BIDI_STREAMS
                                       : ATOM_UNIDI_STREAMS);

  send_to_conn_owner(c_ctx, report);
  return QUIC_STATUS_SUCCESS;
}

static QUIC_STATUS
handle_connection_event_ideal_processor_changed(
    __unused_parm__ QuicerConnCTX *c_ctx,
    __unused_parm__ QUIC_CONNECTION_EVENT *Event)
{
  assert(QUIC_CONNECTION_EVENT_IDEAL_PROCESSOR_CHANGED == Event->Type);
  // @NOTE: improve performance if we could move owner proc closer to
  // the 'ideal processor'
  return QUIC_STATUS_SUCCESS;
}

static QUIC_STATUS
handle_connection_event_datagram_state_changed(QuicerConnCTX *c_ctx,
                                               QUIC_CONNECTION_EVENT *Event)
{
  handle_dgram_state_changed_event(c_ctx, Event);
  return QUIC_STATUS_SUCCESS;
}

static QUIC_STATUS
handle_connection_event_datagram_received(QuicerConnCTX *c_ctx,
                                          QUIC_CONNECTION_EVENT *Event)
{
  assert(QUIC_CONNECTION_EVENT_DATAGRAM_RECEIVED == Event->Type);
  handle_dgram_recv_event(c_ctx, Event);
  return QUIC_STATUS_SUCCESS;
}

static QUIC_STATUS
handle_connection_event_datagram_send_state_changed(
    QuicerConnCTX *c_ctx, QUIC_CONNECTION_EVENT *Event)
{
  assert(QUIC_CONNECTION_EVENT_DATAGRAM_SEND_STATE_CHANGED == Event->Type);
  handle_dgram_send_state_event(c_ctx, Event);
  return QUIC_STATUS_SUCCESS;
}

static QUIC_STATUS
handle_connection_event_resumed(QuicerConnCTX *c_ctx,
                                QUIC_CONNECTION_EVENT *Event)
{
  assert(QUIC_CONNECTION_EVENT_RESUMED == Event->Type);
  ErlNifEnv *env = c_ctx->env;
  ERL_NIF_TERM edata;
  if (Event->RESUMED.ResumptionStateLength > 0
      && !Event->RESUMED.ResumptionState)
    {
      unsigned char *binbuff = enif_make_new_binary(
          env, Event->RESUMED.ResumptionStateLength, &edata);
      CxPlatCopyMemory(binbuff,
                       Event->RESUMED.ResumptionState,
                       Event->RESUMED.ResumptionStateLength);
    }
  else
    {
      edata = ATOM_FALSE;
    }

  ERL_NIF_TERM report = make_event(
      env, ATOM_CONN_RESUMED, enif_make_resource(env, c_ctx), edata);
  send_to_conn_owner(c_ctx, report);
  return QUIC_STATUS_SUCCESS;
}

static QUIC_STATUS
handle_connection_event_resumption_ticket_received(
    QuicerConnCTX *c_ctx, QUIC_CONNECTION_EVENT *Event)
{
  assert(QUIC_CONNECTION_EVENT_RESUMPTION_TICKET_RECEIVED == Event->Type);
  ErlNifEnv *env = c_ctx->env;
  ERL_NIF_TERM report;

  if (conn_event_enabled(c_ctx, QUICER_CONNECTION_EVENT_MASK_NST))
    {
      ERL_NIF_TERM ticket;
      unsigned char *ticket_buff = enif_make_new_binary(
          env,
          Event->RESUMPTION_TICKET_RECEIVED.ResumptionTicketLength,
          &ticket);
      if (ticket_buff && ticket)
        {

          CxPlatCopyMemory(
              ticket_buff,
              Event->RESUMPTION_TICKET_RECEIVED.ResumptionTicket,
              Event->RESUMPTION_TICKET_RECEIVED.ResumptionTicketLength);

          report = make_event(
              env, ATOM_NST_RECEIVED, enif_make_resource(env, c_ctx), ticket);
          send_to_conn_owner(c_ctx, report);
        }
    }
  else // if QUICER_CONNECTION_EVENT_MASK_NST is unset in event_mask, we
       // just store it in the c_ctx
       // @TODO:TBD maybe we don't need it at all.
    {
      if (c_ctx->ResumptionTicket)
        {
          CXPLAT_FREE(c_ctx->ResumptionTicket, QUICER_RESUME_TICKET);
        }
      c_ctx->ResumptionTicket = (QUIC_BUFFER *)CXPLAT_ALLOC_NONPAGED(
          sizeof(QUIC_BUFFER)
              + Event->RESUMPTION_TICKET_RECEIVED.ResumptionTicketLength,
          QUICER_RESUME_TICKET);

      if (c_ctx->ResumptionTicket)
        {
          c_ctx->ResumptionTicket->Buffer
              = (uint8_t *)(c_ctx->ResumptionTicket + 1);
          c_ctx->ResumptionTicket->Length
              = Event->RESUMPTION_TICKET_RECEIVED.ResumptionTicketLength;
          CxPlatCopyMemory(
              c_ctx->ResumptionTicket->Buffer,
              Event->RESUMPTION_TICKET_RECEIVED.ResumptionTicket,
              Event->RESUMPTION_TICKET_RECEIVED.ResumptionTicketLength);
        }
    }
  return QUIC_STATUS_SUCCESS;
}

static QUIC_STATUS
handle_connection_event_peer_certificate_received(QuicerConnCTX *c_ctx,
                                                  QUIC_CONNECTION_EVENT *Event)
{
  // Only with QUIC_CREDENTIAL_FLAG_INDICATE_CERTIFICATE_RECEIVED set
  assert(QUIC_CONNECTION_EVENT_PEER_CERTIFICATE_RECEIVED == Event->Type);
  // Validate against CA certificates using OpenSSL API:s
  X509 *cert = (X509 *)Event->PEER_CERTIFICATE_RECEIVED.Certificate;
  X509_STORE_CTX *chains = Event->PEER_CERTIFICATE_RECEIVED.Chain;

  // Publish the retained certificate under the same lock as peercert1.
  // The event's certificate remains owned by MsQuic throughout this callback.
  X509 *new_cert = X509_dup(cert);
  if (cert && !new_cert)
    {
      return QUIC_STATUS_OUT_OF_MEMORY;
    }
  enif_mutex_lock(c_ctx->lock);
  X509 *old_cert = c_ctx->peer_cert;
  c_ctx->peer_cert = new_cert;
  BOOLEAN custom_verify = c_ctx->custom_verify;
  enif_mutex_unlock(c_ctx->lock);
  X509_free(old_cert);

  if (custom_verify)
    {
      ErlNifEnv *env = c_ctx->env;
      ERL_NIF_TERM ConnHandle = enif_make_resource(env, c_ctx);
      ERL_NIF_TERM DerCert = x509_cert_to_ebinary(env, cert);

      ERL_NIF_TERM report = make_event(
          env,
          ATOM_PEER_CERT_RECEIVED,
          ConnHandle,
          enif_make_tuple2(env, DerCert, x509_ctx_to_cert_chain(env, chains)));

      if (!send_to_conn_owner(c_ctx, report))
        {
          // handshake should fail, thus NO Pending cert validation..
          return QUIC_STATUS_UNREACHABLE;
        }

      return QUIC_STATUS_PENDING;
    } // end of custom_verify

  return QUIC_STATUS_SUCCESS;

  /* @TODO validate SNI */
}

/*
** parse optional conn opt: local addr
*/
ERL_NIF_TERM
parse_conn_local_address(ErlNifEnv *env,
                         ERL_NIF_TERM eoptions,
                         QuicerConnCTX *c_ctx)
{

  ERL_NIF_TERM evalue;
  ERL_NIF_TERM res = ATOM_OK;
  if (enif_get_map_value(
          env, eoptions, ATOM_QUIC_PARAM_CONN_LOCAL_ADDRESS, &evalue))
    {
      return set_connection_opt(
          env, c_ctx, ATOM_QUIC_PARAM_CONN_LOCAL_ADDRESS, evalue, ATOM_FALSE);
    }
  return res;
}

/*
** parse optional conn opt: disable_1rtt_encryption
*/
ERL_NIF_TERM
parse_conn_disable_1rtt_encryption(ErlNifEnv *env,
                                   ERL_NIF_TERM eoptions,
                                   QuicerConnCTX *c_ctx)
{
  ERL_NIF_TERM evalue;
  if (enif_get_map_value(env,
                         eoptions,
                         ATOM_QUIC_PARAM_CONN_DISABLE_1RTT_ENCRYPTION,
                         &evalue))
    {
      return set_connection_opt(env,
                                c_ctx,
                                ATOM_QUIC_PARAM_CONN_DISABLE_1RTT_ENCRYPTION,
                                evalue,
                                ATOM_FALSE);
    }
  return ATOM_OK;
}

/*
** parse optional conn opt: nst (resume_ticket)
**
** resume connection with NST binary
*/
ERL_NIF_TERM
parse_conn_resume_ticket(ErlNifEnv *env,
                         ERL_NIF_TERM eoptions,
                         QuicerConnCTX *c_ctx)
{
  ERL_NIF_TERM evalue;
  if (enif_get_map_value(env, eoptions, ATOM_NST, &evalue))
    {
      return set_connection_opt(env,
                                c_ctx,
                                ATOM_QUIC_PARAM_CONN_RESUMPTION_TICKET,
                                evalue,
                                ATOM_FALSE);
    }
  return ATOM_OK;
}

/*
 * parse optional conn opt: quic_event_mask
 *
 */
ERL_NIF_TERM
parse_conn_event_mask(ErlNifEnv *env,
                      ERL_NIF_TERM eoptions,
                      QuicerConnCTX *c_ctx)
{
  ERL_NIF_TERM evalue;
  if (enif_get_map_value(env, eoptions, ATOM_QUIC_EVENT_MASK, &evalue))
    {
      if (!enif_get_uint(env, evalue, &(c_ctx->event_mask)))
        {
          return ERROR_TUPLE_2(ATOM_QUIC_EVENT_MASK);
        }
    }
  return ATOM_OK;
}

ERL_NIF_TERM
get_connectionsX(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[])
{
  QuicerRegistrationCTX *r_ctx = NULL;
  ERL_NIF_TERM res = enif_make_list(env, 0);
  if (argc == 0) // use global registration
    {
      r_ctx = &G_r_ctx;
    }
  else
    {
      if (!enif_get_resource(env, argv[0], ctx_reg_t, (void **)&r_ctx))
        {
          return ERROR_TUPLE_2(ATOM_BADARG);
        }
    }

  if (!get_reg_handle(r_ctx))
    {
      return ERROR_TUPLE_2(ATOM_QUIC_REGISTRATION);
    }
  enif_mutex_lock(r_ctx->lock);
  CXPLAT_LIST_ENTRY *Entry = r_ctx->Connections.Flink;
  while (Entry != &r_ctx->Connections)
    {
      QuicerConnCTX *c_ctx
          = CXPLAT_CONTAINING_RECORD(Entry, QuicerConnCTX, RegistrationLink);
      if (get_conn_handle(c_ctx))
        {
          res = enif_make_list_cell(env, enif_make_resource(env, c_ctx), res);
        }
      Entry = Entry->Flink;
    }
  enif_mutex_unlock(r_ctx->lock);

  // We must deref c_ctx without locking the r_ctx
  // becasue deref c_ctx may cause connection close and then trigger callback
  // that destroy c_ctx which locks r_ctx in another thread, causing dead lock
  put_conn_handles(env, res);
  put_reg_handle(r_ctx); // get_connectionsX

  return res;
}

ERL_NIF_TERM
count_reg_connsX(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[])
{
  QuicerRegistrationCTX *r_ctx = NULL;
  ERL_NIF_TERM res = ATOM_UNDEFINED;
  uint32_t count = 0;
  if (argc == 0) // use global registration
    {
      r_ctx = &G_r_ctx;
    }
  else
    {
      if (!enif_get_resource(env, argv[0], ctx_reg_t, (void **)&r_ctx))
        {
          return ERROR_TUPLE_2(ATOM_BADARG);
        }
    }
  if (!get_reg_handle(r_ctx))
    {
      res = ERROR_TUPLE_2(ATOM_QUIC_REGISTRATION);
      goto exit;
    }
  enif_mutex_lock(r_ctx->lock);
  CXPLAT_LIST_ENTRY *Entry = r_ctx->Connections.Flink;
  while (Entry != &r_ctx->Connections)
    {
      Entry = Entry->Flink;
      count++;
    }
  enif_mutex_unlock(r_ctx->lock);

  res = enif_make_uint(env, count);
  put_reg_handle(r_ctx); // conn count

exit:
  return res;
}

ERL_NIF_TERM
get_conn_owner1(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[])
{
  QuicerConnCTX *c_ctx = NULL;
  ERL_NIF_TERM res = ATOM_UNDEFINED;
  CXPLAT_FRE_ASSERT(argc == 1);
  if (!enif_get_resource(env, argv[0], ctx_connection_t, (void **)&c_ctx))
    {
      return ERROR_TUPLE_2(ATOM_BADARG);
    }

  enif_mutex_lock(c_ctx->lock);
  if (c_ctx->owner == NULL)
    {
      res = ERROR_TUPLE_2(ATOM_UNDEFINED);
      goto exit;
    }
  res = SUCCESS(enif_make_pid(env, &(c_ctx->owner->Pid)));
exit:
  enif_mutex_unlock(c_ctx->lock);
  return res;
}

/*
** Helper function.
** put a list of connection handles
*/
void
put_conn_handles(ErlNifEnv *env, ERL_NIF_TERM conn_handles)
{
  ERL_NIF_TERM head;
  ERL_NIF_TERM tail;
  QuicerConnCTX *c_ctx = NULL;
  while (enif_get_list_cell(env, conn_handles, &head, &tail))
    {
      if (enif_get_resource(env, head, ctx_connection_t, (void **)&c_ctx))
        {
          put_conn_handle(c_ctx);
        }
      conn_handles = tail;
    }
}

QUIC_STATUS
selected_owner_unreachable(QuicerStreamCTX *s_ctx)
{
  ErlNifEnv *env = s_ctx ? s_ctx->env : NULL;
  if (!s_ctx)
    {
      TP_CB_3(owner_unreachable, 0, 1);
      return QUIC_STATUS_UNREACHABLE;
    }
  TP_CB_3(owner_unreachable, (uintptr_t)s_ctx->Stream, 0);
  s_ctx->is_closed = TRUE;
  // @NOTE: unset Stream handle to avoid double closing
  //        becasue we are rejecting it and MsQuic internally will
  //        close it.
  s_ctx->Stream = NULL;
  // No stream callback is installed on rejection, so no shutdown-complete
  // callback will release this stream's reference to the connection.
  // Drop the resource terms in the callback environment before releasing it.
  enif_clear_env(env);
  put_stream_handle(s_ctx);
  return QUIC_STATUS_UNREACHABLE;
}

///_* Emacs
///====================================================================
/// Local Variables:
/// allout-layout: t
/// c-indent-level: 2
/// End:
