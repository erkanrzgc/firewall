# Contributing

Thank you for helping build a safer host firewall.

1. Open an issue for large architecture or policy-schema changes.
2. Keep changes focused and preserve strict capability failures.
3. Add tests for policy semantics, rollback behavior, bounded channels, and
   platform-specific behavior.
4. Run:

   ```sh
   gofmt -w .
   go vet ./...
   go test -race ./...
   ```

5. Update the schema, protobuf contract, examples, and documentation together
   when a public field changes.

Native enforcement changes require integration evidence. Linux changes should
include network namespace/veth tests; Windows changes should include disposable
VM/runner evidence. Do not make tests depend on the developer's live firewall.

Commits must use the real contributor's identity. Do not add generated
co-author, bot-author, contributor, or acknowledgement entries. All
contributors must follow [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
