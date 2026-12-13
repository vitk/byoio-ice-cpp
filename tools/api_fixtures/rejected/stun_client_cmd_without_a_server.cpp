// rejected because: `field-initializers`
// A command is sent somewhere: `StunClientCmd::server` is the one field of the
// command with no default member initializer, so a braced command which names
// the rest and not the server is warned of under -Wextra, and here does not
// compile. Give the command its server. The reason is the end of the flag's
// name alone, because its front differs by compiler (tools/README.md, "The
// fixture check"): GCC and Clang 18 print `missing-field-initializers`, and
// Clang 19 and later `missing-designated-field-initializers`.
#include "byoio/stun/client.hpp"

void command_to_nowhere() {
    const byoio::stun::StunClientCmd command{.username = "alice"};
    static_cast<void>(command);
}
