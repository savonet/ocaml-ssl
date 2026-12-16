open Alcotest

(* The server retries the handshake on a non-blocking socket, waiting in
   [Unix.select], which releases the runtime lock for the client thread. *)
let accept_with_alpn_select accept =
  let listener = Unix.socket Unix.PF_INET Unix.SOCK_STREAM 0 in
  Unix.bind listener (Unix.ADDR_INET (Unix.inet_addr_loopback, 0));
  Unix.listen listener 1;
  let server_context = Ssl.create_context TLSv1_3 Server_context in
  Ssl.use_certificate server_context "server.pem" "server.key";
  Ssl.set_context_alpn_select_callback server_context (fun protos ->
      List.nth_opt protos 0);
  let client_protocol = ref None in
  let client_sock = Unix.socket Unix.PF_INET Unix.SOCK_STREAM 0 in
  let client =
    Thread.create
      (fun () ->
        Unix.connect client_sock (Unix.getsockname listener);
        let ssl =
          Ssl.embed_socket client_sock
            (Ssl.create_context TLSv1_3 Client_context)
        in
        Ssl.set_alpn_protos ssl ["h2"];
        Ssl.connect ssl;
        client_protocol := Ssl.get_negotiated_alpn_protocol ssl)
      ()
  in
  let sock, _ = Unix.accept listener in
  Unix.set_nonblock sock;
  let ssl = Ssl.embed_socket sock server_context in
  let rec loop () =
    match accept ssl with
      | () -> ()
      | exception Ssl.Accept_error (Error_want_read | Error_want_write) ->
          ignore (Unix.select [sock] [] [] 0.1 : _ * _ * _);
          loop ()
  in
  loop ();
  let server_protocol = Ssl.get_negotiated_alpn_protocol ssl in
  Thread.join client;
  Unix.close client_sock;
  Unix.close sock;
  Unix.close listener;
  (server_protocol, !client_protocol)

let test_runtime_lock_accept () =
  let server, client = accept_with_alpn_select Ssl.Runtime_lock.accept in
  check (option string) "server protocol" (Some "h2") server;
  check (option string) "client protocol" (Some "h2") client

let test_accept () =
  let server, client = accept_with_alpn_select Ssl.accept in
  check (option string) "server protocol" (Some "h2") server;
  check (option string) "client protocol" (Some "h2") client

let () =
  run "Ssl.Runtime_lock with ALPN select"
    [
      ( "accept",
        [
          test_case "Ssl.Runtime_lock.accept" `Quick test_runtime_lock_accept;
          test_case "Ssl.accept" `Quick test_accept;
        ] );
    ]
