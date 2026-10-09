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

#include "quicer_listener.h"
#include "quicer_config.h"
#include "quicer_tls.h"
#include "quicer_tp.h"
#include <netinet/in.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

extern QuicerRegistrationCTX G_r_ctx;
extern pthread_mutex_t GRegLock;

BOOLEAN parse_registration(ErlNifEnv *env,
                           ERL_NIF_TERM options,
                           QuicerRegistrationCTX **r_ctx);

QUIC_STATUS
ServerListenerCallback(__unused_parm__ HQUIC Listener,
                       void *Context,
                       QUIC_LISTENER_EVENT *Event)
{
  QUIC_STATUS Status = QUIC_STATUS_SUCCESS;
  QuicerListenerCTX *l_ctx = (QuicerListenerCTX *)Context;
  QuicerConnCTX *c_ctx = NULL;

  BOOLEAN is_worker = (enif_thread_type() == ERL_NIF_THR_UNDEFINED);

  if (is_worker)
    {
      enif_mutex_lock(l_ctx->lock);
    }

  switch (Event->Type)
    {
    case QUIC_LISTENER_EVENT_NEW_CONNECTION:

      CXPLAT_DBG_ASSERT(l_ctx->r_ctx);

      if (!get_reg_handle(l_ctx->r_ctx))
        {
          Status = QUIC_STATUS_UNREACHABLE;
          goto Error;
        }
      QuicerRegistrationCTX *r_ctx = l_ctx->r_ctx;

      //
      // Note, c_ctx is newly init here, don't grab lock.
      //
      if (!(c_ctx = init_c_ctx()))
        {
          Status = QUIC_STATUS_OUT_OF_MEMORY;
          put_reg_handle(r_ctx);
          goto Error;
        }

      // assign r_ctx of c_ctx
      // Native acceptance owns this parent reference, but enumeration must
      // not expose the connection until all rejection paths have passed.
      c_ctx->r_ctx = r_ctx;

      ErlNifEnv *env = c_ctx->env;

      c_ctx->Connection = Event->NEW_CONNECTION.Connection;

      CXPLAT_DBG_ASSERT(l_ctx->config_ctx);

      // Keep resource for c_ctx
      CXPLAT_FRE_ASSERT(get_config_handle(l_ctx->config_ctx));

      c_ctx->config_ctx = l_ctx->config_ctx;

      ACCEPTOR *conn_owner = AcceptorDequeue(l_ctx->acceptor_queue);

      if (!conn_owner)
        {
          TP_CB_3(no_acceptor, (uintptr_t)c_ctx->Connection, 0);
          Status = QUIC_STATUS_UNREACHABLE;
          // @NOTE: We are going to reject the connection,
          // we will not be the owner of this connection
          // msquic will close the Connection Handle internally.
          c_ctx->Connection = NULL;

          // @NOTE: we don't hold the lock of c_ctx since it is new conn.
          put_conn_handle(c_ctx);
          CXPLAT_FRE_ASSERTMSG(
              __atomic_load_n(&r_ctx->ref_count, __ATOMIC_RELAXED) > 0,
              "Listener should still own the r_ctx");
          goto Error;
        }
      TP_CB_3(acceptor_hit, (uintptr_t)c_ctx->Connection, 0);
      c_ctx->owner = conn_owner;
      c_ctx->custom_verify = l_ctx->custom_verify;

      if (l_ctx->allow_insecure)
        {
          BOOLEAN value = TRUE;
          MsQuic->SetParam(Event->NEW_CONNECTION.Connection,
                           // 0x0500000F,
                           QUIC_PARAM_CONN_DISABLE_1RTT_ENCRYPTION,
                           sizeof(value),
                           &value);
        }

      // @TODO check ret values of  memcpy and addr to string...
      QUIC_ADDR_STR addrStr_local = { 0 };
      QuicAddrToString(Event->NEW_CONNECTION.Info->LocalAddress,
                       &addrStr_local);
      QUIC_ADDR_STR addrStr_remote = { 0 };
      QuicAddrToString(Event->NEW_CONNECTION.Info->RemoteAddress,
                       &addrStr_remote);

      ERL_NIF_TERM eserver_name;
      unsigned char *server_name = enif_make_new_binary(
          env, Event->NEW_CONNECTION.Info->ServerNameLength, &eserver_name);
      // SNI is optional; without it ServerName is NULL and its length is zero.
      if (Event->NEW_CONNECTION.Info->ServerNameLength > 0)
        {
          CxPlatCopyMemory(server_name,
                           Event->NEW_CONNECTION.Info->ServerName,
                           Event->NEW_CONNECTION.Info->ServerNameLength);
        }

      ERL_NIF_TERM ealpns;
      CxPlatCopyMemory(
          enif_make_new_binary(
              env, Event->NEW_CONNECTION.Info->NegotiatedAlpnLength, &ealpns),
          Event->NEW_CONNECTION.Info->NegotiatedAlpn,
          Event->NEW_CONNECTION.Info->NegotiatedAlpnLength);

      ERL_NIF_TERM eclient_alpns;
      CxPlatCopyMemory(enif_make_new_binary(
                           env,
                           Event->NEW_CONNECTION.Info->ClientAlpnListLength,
                           &eclient_alpns),
                       Event->NEW_CONNECTION.Info->ClientAlpnList,
                       Event->NEW_CONNECTION.Info->ClientAlpnListLength);

      ERL_NIF_TERM ecrypto_buffer;
      CxPlatCopyMemory(
          enif_make_new_binary(env,
                               Event->NEW_CONNECTION.Info->CryptoBufferLength,
                               &ecrypto_buffer),
          Event->NEW_CONNECTION.Info->CryptoBuffer,
          Event->NEW_CONNECTION.Info->CryptoBufferLength);

      ERL_NIF_TERM props_name[] = {
        ATOM_VER,           // version
        ATOM_LOCAL_ADDR,    // local addr
        ATOM_REMOTE_ADDR,   // remote addr
        ATOM_SERVER_NAME,   // server name
        ATOM_ALPNS,         // alpns
        ATOM_CLIENT_ALPNS,  // client alpns
        ATOM_CRYPTO_BUFFER, // crypto buffer
      };

      ERL_NIF_TERM props_value[] = {
        enif_make_uint(env,
                       Event->NEW_CONNECTION.Info->QuicVersion), // version
        // @TODO:TBD Binary is better?
        enif_make_string(
            env, addrStr_local.Address, ERL_NIF_LATIN1), // local addr
        enif_make_string(
            env, addrStr_remote.Address, ERL_NIF_LATIN1), // remote addr //
        eserver_name,                                     // server name
        ealpns,                                           // alpns
        eclient_alpns,                                    // client alpns
        ecrypto_buffer,                                   // crypto buffer
      };

      ERL_NIF_TERM report
          = make_event_with_props(env,
                                  ATOM_NEW_CONN,
                                  enif_make_resource(env, c_ctx),
                                  props_name,
                                  props_value,
                                  7);
      c_ctx->is_closed = FALSE; // fully initialized before resource delivery
      if (!enif_send(NULL, &(c_ctx->owner->Pid), NULL, report))
        {
          c_ctx->is_closed = TRUE; // still private: delivery failed
          Status = QUIC_STATUS_INTERNAL_ERROR;

          // We are going to reject the connection,
          // we will not be the owner this connection
          // msquic will close the Connection Handle internally.
          // Set it to NULL to avoid close it in resource_conn_dealloc_callback
          c_ctx->Connection = NULL;

          // However, we still need to free the c_ctx
          // note, we don't hold the lock of c_ctx since it is new conn.
          enif_clear_env(env); // drop the unsent report's self-reference
          put_conn_handle(c_ctx);
          goto Error;
        }

      CXPLAT_DBG_ASSERT(r_ctx);

      //
      // A new connection is being attempted by a client. For the handshake to
      // proceed, the server must provide a configuration for QUIC to use. The
      // app MUST set the callback handler before returning.
      //
      MsQuic->SetCallbackHandler(Event->NEW_CONNECTION.Connection,
                                 (void *)ServerConnectionCallback,
                                 c_ctx);

      if (l_ctx->ssl_keylogfile)
        {
          char *ssl_keylogfile
              = CXPLAT_ALLOC_NONPAGED(l_ctx->ssl_keylogfile_len, QUICER_TRACE);
          if (ssl_keylogfile)
            {
              strncpy(ssl_keylogfile,
                      l_ctx->ssl_keylogfile,
                      l_ctx->ssl_keylogfile_len);
              set_conn_sslkeylogfile(c_ctx, ssl_keylogfile);
            }
        }

      CONN_LINK_REGISTRATION(c_ctx, r_ctx);
      enif_clear_env(env);
      break;

    case QUIC_LISTENER_EVENT_STOP_COMPLETE:
      // **Note**, this callback event from msquic can be triggered by either
      // `MsQuicListenerClose` or `MsQuicListenerStop`.
      env = l_ctx->env;

      enif_send(NULL,
                &(l_ctx->listenerPid),
                env,
                enif_make_tuple3(env,
                                 ATOM_QUIC,
                                 ATOM_LISTENER_STOPPED,
                                 enif_make_resource(env, l_ctx)));
      l_ctx->is_stopped = TRUE;
      enif_clear_env(env);
      break;
    default:
      break;
    }

Error:
  if (is_worker)
    {
      enif_mutex_unlock(l_ctx->lock);
    }
  return Status;
}

ERL_NIF_TERM
listen2(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[])
{
  QUIC_STATUS Status = QUIC_STATUS_SUCCESS;
  ERL_NIF_TERM ret = ATOM_OK;

  ERL_NIF_TERM elisten_on = argv[0];
  ERL_NIF_TERM options = argv[1];

  QUIC_ADDR Address = {};
  HQUIC Registration = NULL;

  CXPLAT_FRE_ASSERT(argc == 2);

  if (!enif_is_map(env, options))
    {
      return ERROR_TUPLE_2(ATOM_BADARG);
    }

  // Check ListenOn string
  if (!parse_listen_on(env, elisten_on, &Address))
    {
      return ERROR_TUPLE_2(ATOM_BADARG);
    }

  // Start build CredConfig from with listen opts
  QUIC_CREDENTIAL_CONFIG CredConfig;

  ret = eoptions_to_cred_config(env, options, &CredConfig);

  if (!IS_SAME_TERM(ret, ATOM_OK))
    {
      return ERROR_TUPLE_2(ret);
    }

  // New l_ctx
  QuicerListenerCTX *l_ctx = init_l_ctx();

  if (!l_ctx)
    {
      free_certificate(&CredConfig);
      return ERROR_TUPLE_2(ATOM_ERROR_NOT_ENOUGH_MEMORY);
    }

  // *********  ANY ERROR below this line should goto `exit-*`   **************

  // Get Reg for l_ctx, quic_registration is optional
  if (!parse_registration(env, options, &l_ctx->r_ctx))
    {
      ret = ERROR_TUPLE_2(ATOM_QUIC_REGISTRATION);
      goto exit;
    }

  if (l_ctx->r_ctx)
    {
      // quic_registration is set,
      // none-global registration.
      CXPLAT_DBG_ASSERT(l_ctx->r_ctx != &G_r_ctx);
      if (!get_reg_handle(l_ctx->r_ctx))
        {
          l_ctx->r_ctx = NULL;
          ret = ERROR_TUPLE_2(ATOM_QUIC_REGISTRATION);
          goto exit;
        }
    }
  else
    {
      // quic_registration is not set, use global registration
      if (!get_reg_handle(&G_r_ctx))
        {
          ret = ERROR_TUPLE_2(ATOM_QUIC_REGISTRATION);
          goto exit;
        }
      l_ctx->r_ctx = &G_r_ctx;
    }

  CXPLAT_DBG_ASSERT(l_ctx->r_ctx);
  // Set owner for l_ctx
  if (!enif_self(env, &(l_ctx->listenerPid)))
    {
      ret = ERROR_TUPLE_2(ATOM_BAD_PID);
      goto exit;
    }

  Registration = l_ctx->r_ctx->Registration;
  l_ctx->config_ctx = init_config_ctx();
  if (!l_ctx->config_ctx)
    {
      ret = ERROR_TUPLE_2(ATOM_ERROR_NOT_ENOUGH_MEMORY);
      goto exit;
    }

  // Now load server config
  ret = ServerLoadConfiguration(env,
                                &options,
                                Registration,
                                &l_ctx->config_ctx->Configuration,
                                &CredConfig);
  if (!IS_SAME_TERM(ATOM_OK, ret))
    {
      // @TODO unsure 3 elem tuple is the best way to return error
      ret = ERROR_TUPLE_3(ATOM_CONFIG_ERROR, ret);
      goto exit;
    }

  // mon will be removed when triggered or when l_ctx is dealloc.
  if (0
      != enif_monitor_process(
          env, l_ctx, &l_ctx->listenerPid, &l_ctx->owner_mon))
    {
      ret = ERROR_TUPLE_2(ATOM_BAD_MON);
      goto exit;
    }

  l_ctx->is_monitored = TRUE;
  // Now open listener
  if (QUIC_FAILED(Status = MsQuic->ListenerOpen(
                      // Listener registration
                      Registration,
                      ServerListenerCallback,
                      l_ctx,
                      &l_ctx->Listener)))
    {
      ret = ERROR_TUPLE_3(ATOM_LISTENER_OPEN_ERROR, ATOM_STATUS(Status));
      goto exit;
    }
  l_ctx->is_closed = FALSE;

  // Now try to start listener
  unsigned alpn_buffer_length = 0;
  QUIC_BUFFER *alpn_buffers = NULL;

  // Allow insecure, default is false
  ERL_NIF_TERM eisInsecure;
  if (enif_get_map_value(env, options, ATOM_ALLOW_INSECURE, &eisInsecure)
      && IS_SAME_TERM(eisInsecure, ATOM_TRUE))
    {
      l_ctx->allow_insecure = TRUE;
    }

  if (!load_alpn(env, &options, &alpn_buffer_length, &alpn_buffers))
    {
      ret = ERROR_TUPLE_2(ATOM_ALPN);
      goto exit;
    }

  l_ctx->ssl_keylogfile
      = str_from_map(env, ATOM_SSL_KEYLOGFILE_NAME, &options, NULL, PATH_MAX);
  l_ctx->ssl_keylogfile_len
      = l_ctx->ssl_keylogfile ? strlen(l_ctx->ssl_keylogfile) + 1 : 0;
  CXPLAT_FRE_ASSERT(l_ctx->ssl_keylogfile_len < PATH_MAX);

  ERL_NIF_TERM custom_verify;
  if (enif_get_map_value(env, options, ATOM_CUSTOM_VERIFY, &custom_verify)
      && IS_SAME_TERM(custom_verify, ATOM_TRUE))
    {
      l_ctx->custom_verify = TRUE;
    }
  else
    {
      l_ctx->custom_verify = FALSE;
    }

  // Start Listener
  Status = MsQuic->ListenerStart(
      l_ctx->Listener, alpn_buffers, alpn_buffer_length, &Address);
  free_alpn_buffers(alpn_buffers, alpn_buffer_length);

  if (QUIC_FAILED(Status))
    {
      TP_NIF_3(start_fail, (uintptr_t)(l_ctx->Listener), Status);
      l_ctx->is_closed = TRUE;
      ret = ERROR_TUPLE_3(ATOM_LISTENER_START_ERROR, ATOM_STATUS(Status));
      goto exit;
    }

  ERL_NIF_TERM listenHandle = enif_make_resource(env, l_ctx);
  // @TODO move it to earlier?
  free_certificate(&CredConfig);
  // Publish only after setup, with the return term already keeping the VM
  // allocation alive if an enumerator immediately closes the listener.
  LISTENER_LINK_REGISTRATION(l_ctx, l_ctx->r_ctx);
  return OK_TUPLE_2(listenHandle);

exit: // errors..
  free_certificate(&CredConfig);
  l_ctx->is_closed = TRUE;
  put_listener_handle(l_ctx);
  return ret;
}

ERL_NIF_TERM
close_listener1(ErlNifEnv *env,
                __unused_parm__ int argc,
                const ERL_NIF_TERM argv[])
{
  QuicerListenerCTX *l_ctx;
  ERL_NIF_TERM ret = ATOM_OK;

  if (!enif_get_resource(env, argv[0], ctx_listener_t, (void **)&l_ctx))
    {
      return ERROR_TUPLE_2(ATOM_BADARG);
    }

  enif_mutex_lock(l_ctx->lock);

  if (l_ctx->is_closed)
    {
      enif_mutex_unlock(l_ctx->lock);
      return ERROR_TUPLE_2(ATOM_CLOSED);
    }

  // Claim the lifecycle reference exactly once; close itself runs unlocked.
  l_ctx->is_closed = TRUE;
  enif_mutex_unlock(l_ctx->lock);
  put_listener_handle(l_ctx);
  ret = ATOM_CLOSED;
  return ret;
}

ERL_NIF_TERM
stop_listener1(ErlNifEnv *env,
               __unused_parm__ int argc,
               const ERL_NIF_TERM argv[])
{
  QuicerListenerCTX *l_ctx;
  ERL_NIF_TERM ret = ATOM_OK;
  assert(argc == 1);
  if (!enif_get_resource(env, argv[0], ctx_listener_t, (void **)&l_ctx))
    {
      return ERROR_TUPLE_2(ATOM_BADARG);
    }
  if (!get_listener_handle(l_ctx))
    {
      ret = ERROR_TUPLE_2(ATOM_CLOSED);
      return ret; // follow otp behaviour?
    }
  enif_mutex_lock(l_ctx->lock);
  if (l_ctx->is_stopped)
    {
      ret = ERROR_TUPLE_2(ATOM_LISTENER_STOPPED);
      goto exit;
    }
  l_ctx->is_stopped = TRUE;
  MsQuic->ListenerStop(l_ctx->Listener);

exit:
  enif_mutex_unlock(l_ctx->lock);
  put_listener_handle(l_ctx);
  return ret;
}

// For simplicity, we do not support to switch the Registration
ERL_NIF_TERM
start_listener3(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[])
{
  ERL_NIF_TERM listener_handle = argv[0];
  ERL_NIF_TERM elisten_on = argv[1];
  ERL_NIF_TERM options = argv[2];

  QuicerListenerCTX *l_ctx;
  unsigned alpn_buffer_length = 0;
  QUIC_BUFFER *alpn_buffers = NULL;
  QUIC_ADDR Address = {};
  int UdpPort = 0;

  // Return value
  ERL_NIF_TERM ret = ATOM_OK;
  QUIC_STATUS Status = QUIC_STATUS_SUCCESS;

  QuicerConfigCTX *old_config_ctx = NULL;

  CXPLAT_FRE_ASSERT(argc == 3);

  if (!enif_get_resource(
          env, listener_handle, ctx_listener_t, (void **)&l_ctx))
    {
      return ERROR_TUPLE_2(ATOM_BADARG);
    }

  char listen_on[INET6_ADDRSTRLEN + 6] = { 0 };
  if (enif_get_string(
          env, elisten_on, listen_on, INET6_ADDRSTRLEN + 6, ERL_NIF_LATIN1)
      > 0)
    {
      if (!(QuicAddr4FromString(listen_on, &Address)
            || QuicAddr6FromString(listen_on, &Address)))
        {
          return ERROR_TUPLE_2(ATOM_BADARG);
        }
    }
  else if (enif_get_int(env, elisten_on, &UdpPort) && UdpPort >= 0)
    {
      QuicAddrSetFamily(&Address, QUIC_ADDRESS_FAMILY_UNSPEC);
      QuicAddrSetPort(&Address, (uint16_t)UdpPort);
    }
  else
    {
      return ERROR_TUPLE_2(ATOM_BADARG);
    }

  QuicerConfigCTX *new_config_ctx = init_config_ctx();
  if (!new_config_ctx)
    {
      return ERROR_TUPLE_2(ATOM_ERROR_NOT_ENOUGH_MEMORY);
    }

  QUIC_CREDENTIAL_CONFIG CredConfig = { 0 };
  ret = eoptions_to_cred_config(env, options, &CredConfig);

  if (!IS_SAME_TERM(ret, ATOM_OK))
    {
      enif_release_resource(new_config_ctx);
      return ERROR_TUPLE_2(ret);
    }

  // ===================================================
  // Safe to access l_ctx now
  // ===================================================
  if (!get_listener_handle(l_ctx))
    {
      free_certificate(&CredConfig);
      enif_release_resource(new_config_ctx);
      return ERROR_TUPLE_2(ATOM_CLOSED);
    }
  enif_mutex_lock(l_ctx->lock);

  if (l_ctx->is_closed)
    {
      ret = ERROR_TUPLE_2(ATOM_CLOSED);
      free_certificate(&CredConfig);
      enif_release_resource(new_config_ctx);
      goto exit;
    }

  ret = ServerLoadConfiguration(env,
                                &options,
                                l_ctx->r_ctx->Registration,
                                &new_config_ctx->Configuration,
                                &CredConfig);
  free_certificate(&CredConfig);

  if (!IS_SAME_TERM(ret, ATOM_OK))
    {
      enif_release_resource(new_config_ctx);
      ret = ERROR_TUPLE_2(ret);
      goto exit;
    }

  // Now we swap the config

  if (!load_alpn(env, &options, &alpn_buffer_length, &alpn_buffers))
    {
      enif_release_resource(new_config_ctx);
      ret = ERROR_TUPLE_2(ATOM_ALPN);
      goto exit;
    }
  Status = MsQuic->ListenerStart(
      l_ctx->Listener, alpn_buffers, alpn_buffer_length, &Address);

  free_alpn_buffers(alpn_buffers, alpn_buffer_length);

  if (QUIC_FAILED(Status))
    {
      TP_NIF_3(start_fail, (uintptr_t)(l_ctx->Listener), Status);
      ret = ERROR_TUPLE_3(ATOM_LISTENER_START_ERROR, ATOM_STATUS(Status));
      enif_release_resource(new_config_ctx);
      goto exit;
    }
  l_ctx->is_stopped = FALSE;

  old_config_ctx = l_ctx->config_ctx;
  l_ctx->config_ctx = new_config_ctx;
  // the ongoing handshake will be completed with the old config
  // @TODO We should close config ASAP to make acceptor fail

exit:
  enif_mutex_unlock(l_ctx->lock);
  if (old_config_ctx)
    {
      put_config_handle(old_config_ctx);
    }
  put_listener_handle(l_ctx);
  return ret;
}

// Get listeners from registration
ERL_NIF_TERM
get_listenersX(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[])
{
  QuicerRegistrationCTX *r_ctx = NULL;
  ERL_NIF_TERM res = enif_make_list(env, 0);
  BOOLEAN isGlobal = argc == 0 ? TRUE : FALSE;
  if (isGlobal)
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
      return res;
    }
  enif_mutex_lock(r_ctx->lock);
  CXPLAT_LIST_ENTRY *Entry = r_ctx->Listeners.Flink;
  while (Entry != &r_ctx->Listeners)
    {
      QuicerListenerCTX *l_ctx = CXPLAT_CONTAINING_RECORD(
          Entry, QuicerListenerCTX, RegistrationLink);
      if (get_listener_handle(l_ctx))
        {
          res = enif_make_list_cell(env, enif_make_resource(env, l_ctx), res);
        }
      Entry = Entry->Flink;
    }
  enif_mutex_unlock(r_ctx->lock);
  // Final listener release may need the registration mutex to unlink.
  ERL_NIF_TERM head, tail = res;
  while (enif_get_list_cell(env, tail, &head, &tail))
    {
      QuicerListenerCTX *l_ctx = NULL;
      if (enif_get_resource(env, head, ctx_listener_t, (void **)&l_ctx))
        {
          put_listener_handle(l_ctx);
        }
    }
  put_reg_handle(r_ctx);
  return res;
}

ERL_NIF_TERM
get_listener_owner1(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[])
{
  QuicerListenerCTX *l_ctx;
  ERL_NIF_TERM res = ATOM_UNDEFINED;
  CXPLAT_FRE_ASSERT(argc == 1);
  if (!enif_get_resource(env, argv[0], ctx_listener_t, (void **)&l_ctx))
    {
      return ERROR_TUPLE_2(ATOM_BADARG);
    }
  enif_mutex_lock(l_ctx->lock);
  res = SUCCESS(enif_make_pid(env, &(l_ctx->listenerPid)));
  enif_mutex_unlock(l_ctx->lock);
  return res;
}
