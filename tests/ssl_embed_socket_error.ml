open Alcotest

(* The allocations of varying sizes leave non-zero words where the next
   minor heap cycle places the socket blocks, so a block finalized with
   uninitialized data frees a garbage pointer. *)
let test_invalid_socket_is_collected () =
  let context = Ssl.create_context TLSv1_3 Client_context in
  let invalid_fd : Unix.file_descr = Obj.magic (-1) in
  let refused = ref 0 in
  for i = 1 to 500_000 do
    ignore
      (Sys.opaque_identity (Bytes.make (8 * (1 + (i * 7919 mod 13))) '\xff'));
    match Ssl.embed_socket invalid_fd context with
      | _ -> fail "embed_socket accepted a negative descriptor"
      | exception Ssl.Invalid_socket -> incr refused
  done;
  Gc.full_major ();
  check int "refused descriptors" 500_000 !refused

let () =
  run "Ssl.embed_socket errors"
    [
      ( "embed_socket",
        [
          test_case "Invalid_socket leaves nothing to finalize" `Quick
            test_invalid_socket_is_collected;
        ] );
    ]
