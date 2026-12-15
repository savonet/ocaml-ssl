open Alcotest
open Util

let test_sockets_sni () =
  let addr = Util.server_thread None in

  let context = Ssl.create_context TLSv1_3 Client_context in
  let domain = Unix.domain_of_sockaddr addr in
  let sock = Unix.socket domain Unix.SOCK_STREAM 0 in
  let ssl = Ssl.embed_socket sock context in
  Ssl.set_client_SNI_hostname ssl "localhost";
  Unix.connect sock addr;
  Ssl.connect ssl;
  Ssl.flush ssl;
  Ssl.shutdown_connection ssl;
  check bool "no errors" true (Ssl.get_error_string () |> check_ssl_no_error)

let test_sockets_alpn () =
  let addr = Util.server_thread None in
  let context = Ssl.create_context TLSv1_3 Client_context in
  let domain = Unix.domain_of_sockaddr addr in
  let sock = Unix.socket domain Unix.SOCK_STREAM 0 in
  let ssl = Ssl.embed_socket sock context in
  Ssl.set_alpn_protos ssl ["http/1.1"];
  Unix.connect sock addr;
  Ssl.connect ssl;
  let negotatiated_proto = Ssl.get_negotiated_alpn_protocol ssl in
  Ssl.flush ssl;
  Ssl.shutdown_connection ssl;
  check bool "no errors" true (Ssl.get_error_string () |> check_ssl_no_error);
  check (option string) "protocol negotiated" (Some "http/1.1")
    negotatiated_proto

(* Runs one handshake against a server using [select], returning how the
   server-side accept ended. *)
let server_accept_with_alpn_select select =
  let listener = Unix.socket Unix.PF_INET Unix.SOCK_STREAM 0 in
  Unix.bind listener (Unix.ADDR_INET (Unix.inet_addr_loopback, 0));
  Unix.listen listener 1;
  let server_context = Ssl.create_context TLSv1_3 Server_context in
  Ssl.use_certificate server_context "server.pem" "server.key";
  Ssl.set_context_alpn_select_callback server_context select;
  let server_result = ref "not run" in
  let server =
    Thread.create
      (fun () ->
        let sock, _ = Unix.accept listener in
        let ssl = Ssl.embed_socket sock server_context in
        (server_result :=
           match Ssl.accept ssl with
             | () -> "accepted"
             | exception Ssl.Accept_error _ -> "accept error"
             | exception exn -> Printexc.to_string exn);
        Unix.close sock)
      ()
  in
  let sock = Unix.socket Unix.PF_INET Unix.SOCK_STREAM 0 in
  Unix.connect sock (Unix.getsockname listener);
  let ssl = Ssl.embed_socket sock (Ssl.create_context TLSv1_3 Client_context) in
  Ssl.set_alpn_protos ssl ["http/1.1"];
  (try Ssl.connect ssl with Ssl.Connection_error _ -> ());
  Thread.join server;
  Unix.close sock;
  Unix.close listener;
  !server_result

let test_alpn_select_offered () =
  check string "handshake" "accepted"
    (server_accept_with_alpn_select (fun protos -> List.nth_opt protos 0))

let test_alpn_select_raises () =
  check string "handshake" "accept error"
    (server_accept_with_alpn_select (fun _ -> raise Exit))

let test_alpn_select_not_offered () =
  check string "handshake" "accept error"
    (server_accept_with_alpn_select (fun _ -> Some "h2"))

(* A handshake with a client offering h2, accepted with [accept] on a
   non-blocking socket. The server waits in [Unix.select], which releases the
   runtime lock, so that the client thread runs even when [accept] is
   [Ssl.Runtime_lock.accept], which holds it. After 5 s, the server gives up
   and shuts its side down, which ends the client's handshake too. Each side
   closes its socket only once the other is done, so that neither writes into
   a closed socket: a TLS 1.3 server writes its tickets after the client's
   handshake ended, and a server that refuses at once leaves a client still
   writing its hello. Gives how the accept
   ended, or what [after] gives once it ended well, and the protocol the
   client got if its handshake ended well. *)
let accept_nonblocking ?select ?(after = fun _ -> "accepted") accept =
  let listener = Unix.socket Unix.PF_INET Unix.SOCK_STREAM 0 in
  Unix.bind listener (Unix.ADDR_INET (Unix.inet_addr_loopback, 0));
  Unix.listen listener 1;
  let server_context = Ssl.create_context TLSv1_3 Server_context in
  Ssl.use_certificate server_context "server.pem" "server.key";
  Option.iter (Ssl.set_context_alpn_select_callback server_context) select;
  let client_result = ref None in
  let client_sock = Unix.socket Unix.PF_INET Unix.SOCK_STREAM 0 in
  let client =
    Thread.create
      (fun () ->
        let sock = client_sock in
        Unix.connect sock (Unix.getsockname listener);
        let ssl =
          Ssl.embed_socket sock (Ssl.create_context TLSv1_3 Client_context)
        in
        Ssl.set_alpn_protos ssl ["h2"];
        client_result :=
          match Ssl.connect ssl with
            | () -> Some (Ssl.get_negotiated_alpn_protocol ssl)
            | exception _ -> None)
      ()
  in
  let sock, _ = Unix.accept listener in
  Unix.set_nonblock sock;
  let ssl = Ssl.embed_socket sock server_context in
  let deadline = Unix.gettimeofday () +. 5. in
  let rec loop () =
    match accept ssl with
      | () -> after ssl
      | exception Ssl.Accept_error (Error_want_read | Error_want_write)
        when Unix.gettimeofday () < deadline ->
          ignore (Unix.select [sock] [] [] 0.1 : _ * _ * _);
          loop ()
      | exception Ssl.Accept_error _ -> "accept error"
      | exception Invalid_argument m -> m
  in
  let result = loop () in
  (* The client's handshake ends when it reads the end of the stream; the
     socket stays open meanwhile, since the client may still write to it. *)
  Unix.shutdown sock Unix.SHUTDOWN_SEND;
  Thread.join client;
  Unix.close sock;
  Unix.close client_sock;
  Unix.close listener;
  (result, !client_result)

let first protos = List.nth_opt protos 0

let test_alpn_select_runtime_lock () =
  let result, client =
    accept_nonblocking ~select:first Ssl.Runtime_lock.accept
  in
  check string "the accept fails at once"
    "Ssl.Runtime_lock.accept: the context has an ALPN select callback, which \
     cannot run under Ssl.Runtime_lock"
    result;
  check bool "the client's handshake fails" true (client = None)

let test_alpn_select_released_lock () =
  let result, client = accept_nonblocking ~select:first Ssl.accept in
  check string "the accept" "accepted" result;
  check
    (option (option string))
    "the client's protocol" (Some (Some "h2")) client

let test_alpn_runtime_lock_no_select () =
  let result, client = accept_nonblocking Ssl.Runtime_lock.accept in
  check string "the accept" "accepted" result;
  check (option (option string)) "the client's protocol" (Some None) client

let test_alpn_select_runtime_lock_read () =
  let read ssl =
    match Ssl.Runtime_lock.read ssl (Bytes.create 16) 0 16 with
      | _ -> "read"
      | exception Ssl.Read_error _ -> "read error"
      | exception Invalid_argument m -> m
  in
  let result, client =
    accept_nonblocking ~select:first ~after:read Ssl.accept
  in
  check string "the read fails at once"
    "Ssl.Runtime_lock.read: the context has an ALPN select callback, which \
     cannot run under Ssl.Runtime_lock"
    result;
  check
    (option (option string))
    "the client's protocol" (Some (Some "h2")) client

let test_alpn_invalid_protos () =
  let context = Ssl.create_context TLSv1_3 Client_context in
  let sock = Unix.socket Unix.PF_INET Unix.SOCK_STREAM 0 in
  let ssl = Ssl.embed_socket sock context in
  List.iter
    (fun protos ->
      (match Ssl.set_alpn_protos ssl protos with
        | () -> fail "invalid socket protocols accepted"
        | exception Invalid_argument _ -> ());
      match Ssl.set_context_alpn_protos context protos with
        | () -> fail "invalid context protocols accepted"
        | exception Invalid_argument _ -> ())
    [
      [""];
      [String.make 256 'a'];
      ["http/1.1"; ""];
      List.init 256 (fun _ -> String.make 255 'a');
    ];
  Ssl.set_alpn_protos ssl [String.make 255 'a'];
  Unix.close sock

let () =
  Alcotest.run "Ssl socket functions"
    [
      ( "Sockets",
        [
          test_case "Set client SNI" `Quick test_sockets_sni;
          test_case "ALPN protocols" `Quick test_sockets_alpn;
          test_case "ALPN select offered" `Quick test_alpn_select_offered;
          test_case "ALPN select raises" `Quick test_alpn_select_raises;
          test_case "ALPN select not offered" `Quick
            test_alpn_select_not_offered;
          test_case "ALPN invalid protocols" `Quick test_alpn_invalid_protos;
          test_case "ALPN select under Runtime_lock" `Quick
            test_alpn_select_runtime_lock;
          test_case "ALPN select, non-blocking Ssl.accept" `Quick
            test_alpn_select_released_lock;
          test_case "Runtime_lock.accept without ALPN select" `Quick
            test_alpn_runtime_lock_no_select;
          test_case "ALPN select, then Runtime_lock.read" `Quick
            test_alpn_select_runtime_lock_read;
        ] );
    ]
