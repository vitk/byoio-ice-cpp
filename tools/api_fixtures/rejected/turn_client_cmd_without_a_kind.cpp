// rejected because: `field-initializers`
// `TurnClientCmd::kind` says what the command is, and is the one field of the
// command with no default member initializer: were it given one, this would
// read as an Allocate asking for ten minutes. A braced command which names no
// kind is warned of under -Wextra, and here does not compile. The reason is
// the end of the flag's name, which is where the compilers agree: GCC and
// Clang 18 print `missing-field-initializers`, and Clang 19 and later
// `missing-designated-field-initializers`.
#include "byoio/turn/client.hpp"

void command_of_no_kind() {
    const byoio::turn::TurnClientCmd command{.lifetime = 600};
    static_cast<void>(command);
}
