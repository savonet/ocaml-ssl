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

(* A server that answers [n] connections in turn, each with "pong" after
   reading a line, with [protocol]. *)
let session_server protocol n =
  let listener = Unix.socket Unix.PF_INET Unix.SOCK_STREAM 0 in
  Unix.bind listener (Unix.ADDR_INET (Unix.inet_addr_loopback, 0));
  Unix.listen listener n;
  let context = Ssl.create_context protocol Server_context in
  Ssl.use_certificate context "server.pem" "server.key";
  let server =
    Thread.create
      (fun () ->
        for _ = 1 to n do
          let sock, _ = Unix.accept listener in
          let ssl = Ssl.embed_socket sock context in
          Ssl.accept ssl;
          let buf = Bytes.create 16 in
          ignore (Ssl.read ssl buf 0 16 : int);
          ignore (Ssl.write_substring ssl "pong" 0 4 : int);
          ignore (Ssl.close_notify ssl : bool);
          Unix.close sock
        done;
        Unix.close listener)
      ()
  in
  (server, Unix.getsockname listener)

(* A connection to [addr], with [session] offered if given: whether it
   resumed a session, and its own session, once it read the answer. With
   [on_session], the socket gives its new sessions to it. *)
let session_client ?on_session protocol addr session =
  let sock = Unix.socket Unix.PF_INET Unix.SOCK_STREAM 0 in
  Unix.connect sock addr;
  let ssl =
    Ssl.embed_socket sock (Ssl.create_context protocol Client_context)
  in
  Option.iter (Ssl.set_session_callback ssl) on_session;
  Option.iter (Ssl.set_session ssl) session;
  Ssl.connect ssl;
  (* TLS 1.3: the ticket comes after the handshake, and is read with the
     answer. *)
  if protocol = TLSv1_3 && session = None then
    check bool "TLS 1.3, resumable before reading" false
      (Option.fold ~none:false ~some:Ssl.session_is_resumable
         (Ssl.get_session ssl));
  ignore (Ssl.write_substring ssl "ping\n" 0 5 : int);
  let buf = Bytes.create 16 in
  ignore (Ssl.read ssl buf 0 16 : int);
  let reused = Ssl.session_reused ssl in
  let session = Ssl.get_session ssl in
  ignore (Ssl.close_notify ssl : bool);
  Unix.close sock;
  (reused, session)

let test_session_resumption protocol () =
  let server, addr = session_server protocol 3 in
  let reused, session = session_client protocol addr None in
  check bool "first connection, not resumed" false reused;
  let session = Option.get session in
  check bool "session resumable" true (Ssl.session_is_resumable session);
  let reused, second = session_client protocol addr (Some session) in
  check bool "second connection, resumed" true reused;
  (* OpenSSL's server gives a new ticket after a TLS 1.3 resumption, and
     none with TLS 1.2: the client keeps the session it resumed. *)
  check bool "second connection, a session of its own" (protocol = TLSv1_3)
    (Ssl.session_id (Option.get second) <> Ssl.session_id session);
  let reused, _ = session_client protocol addr None in
  check bool "third connection, without the session" false reused;
  Thread.join server

(* The sessions that the callback gets, connection by connection: OpenSSL's
   server gives two tickets with TLS 1.3, one after a resumption, and with TLS
   1.2 one session, which a resumption keeps. *)
let test_session_callback protocol () =
  let server, addr = session_server protocol 3 in
  let sessions = ref [] in
  let on_session s = sessions := s :: !sessions in
  let reused, _ = session_client ~on_session protocol addr None in
  check bool "first connection, not resumed" false reused;
  let first = List.rev !sessions in
  check int "sessions of the first connection"
    (if protocol = TLSv1_3 then 2 else 1)
    (List.length first);
  List.iter
    (fun s -> check bool "each resumable" true (Ssl.session_is_resumable s))
    first;
  if protocol = TLSv1_3 then
    check bool "two different sessions" true
      (Ssl.session_id (List.nth first 0) <> Ssl.session_id (List.nth first 1));
  sessions := [];
  let reused, _ =
    session_client ~on_session protocol addr (Some (List.hd first))
  in
  check bool "second connection, resumed with the first session" true reused;
  check int "sessions of the resumed connection"
    (if protocol = TLSv1_3 then 1 else 0)
    (List.length !sessions);
  (match (protocol, first) with
    | TLSv1_3, [_; other] ->
        let reused, _ = session_client protocol addr (Some other) in
        check bool "third connection, resumed with the other session" true
          reused
    | _ -> ignore (session_client protocol addr None : bool * _));
  Thread.join server

let test_session_callback_raises () =
  let server, addr = session_server TLSv1_3 1 in
  let sock = Unix.socket Unix.PF_INET Unix.SOCK_STREAM 0 in
  Unix.connect sock addr;
  let ssl = Ssl.embed_socket sock (Ssl.create_context TLSv1_3 Client_context) in
  let calls = ref 0 in
  Ssl.set_session_callback ssl (fun _ ->
      incr calls;
      failwith "on_session");
  Ssl.connect ssl;
  ignore (Ssl.write_substring ssl "ping\n" 0 5 : int);
  let buf = Bytes.create 16 in
  check int "the read returns the answer" 4 (Ssl.read ssl buf 0 16);
  check int "each session given" 2 !calls;
  Unix.close sock;
  Thread.join server

(* On a non-blocking socket, the server's TLS 1.3 tickets arrive before any
   data: the read that takes them raises [Error_want_read], and the sessions
   are given all the same. *)
let test_session_callback_want_read () =
  let server, addr = session_server TLSv1_3 1 in
  let sock = Unix.socket Unix.PF_INET Unix.SOCK_STREAM 0 in
  Unix.connect sock addr;
  let ssl = Ssl.embed_socket sock (Ssl.create_context TLSv1_3 Client_context) in
  let sessions = ref 0 in
  Ssl.set_session_callback ssl (fun _ -> incr sessions);
  Ssl.connect ssl;
  Unix.set_nonblock sock;
  (* The server answers only once the client wrote: until then, each read
     finds tickets or nothing. *)
  let buf = Bytes.create 16 in
  let deadline = Unix.gettimeofday () +. 5. in
  while !sessions < 2 && Unix.gettimeofday () < deadline do
    ignore (Unix.select [sock] [] [] 0.5 : _ * _ * _);
    match Ssl.read ssl buf 0 16 with
      | n -> Alcotest.failf "the read returned %d bytes" n
      | exception Ssl.Read_error Error_want_read -> ()
  done;
  check int "the sessions, given by reads that raised" 2 !sessions;
  Unix.clear_nonblock sock;
  ignore (Ssl.write_substring ssl "ping\n" 0 5 : int);
  check int "the read returns the answer" 4 (Ssl.read ssl buf 0 16);
  Unix.close sock;
  Thread.join server

(* A session offered once the handshake has started is refused: OpenSSL
   would replace the session of the live connection. *)
let test_set_session_after_handshake () =
  let server, addr = session_server TLSv1_3 2 in
  let _, session = session_client TLSv1_3 addr None in
  let session = Option.get session in
  let sock = Unix.socket Unix.PF_INET Unix.SOCK_STREAM 0 in
  Unix.connect sock addr;
  let ssl = Ssl.embed_socket sock (Ssl.create_context TLSv1_3 Client_context) in
  Ssl.connect ssl;
  Alcotest.check_raises "set_session after connect"
    (Invalid_argument "Ssl.set_session") (fun () -> Ssl.set_session ssl session);
  ignore (Ssl.write_substring ssl "ping\n" 0 5 : int);
  let buf = Bytes.create 16 in
  check int "the connection goes on" 4 (Ssl.read ssl buf 0 16);
  check bool "not resumed" false (Ssl.session_reused ssl);
  Unix.close sock;
  Thread.join server

(* Sockets with a callback, freed by the garbage collector: their callbacks
   are released with them. *)
let test_session_callback_freed () =
  let context = Ssl.create_context TLSv1_3 Client_context in
  let released = ref 0 in
  let set () =
    let sock = Unix.socket Unix.PF_INET Unix.SOCK_STREAM 0 in
    let ssl = Ssl.embed_socket sock context in
    let f = ref (fun (_ : Ssl.session) -> ()) in
    Gc.finalise (fun _ -> incr released) f;
    Ssl.set_session_callback ssl (fun s -> !f s);
    Unix.close sock
  in
  for _ = 1 to 100 do
    set ()
  done;
  Gc.full_major ();
  Gc.full_major ();
  Gc.full_major ();
  check bool "the callbacks of freed sockets released" true (!released >= 100)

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
          test_case "Session resumption, TLS 1.3" `Quick
            (test_session_resumption TLSv1_3);
          test_case "Session resumption, TLS 1.2" `Quick
            (test_session_resumption TLSv1_2);
          test_case "Session callback, TLS 1.3" `Quick
            (test_session_callback TLSv1_3);
          test_case "Session callback, TLS 1.2" `Quick
            (test_session_callback TLSv1_2);
          test_case "Session callback raising" `Quick
            test_session_callback_raises;
          test_case "Session callback, non-blocking read" `Quick
            test_session_callback_want_read;
          test_case "Session callbacks of freed sockets" `Quick
            test_session_callback_freed;
          test_case "Session set after the handshake" `Quick
            test_set_session_after_handshake;
        ] );
    ]
