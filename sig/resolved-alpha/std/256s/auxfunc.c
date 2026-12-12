/*
 * Modified by PQMagic Dev Team:
 *   - 2026-11: Delegate evaluation helpers to the shared hardened ICCS implementation. (6c7f559)
 *
 * Original: resolved-alpha NGCC submission reference implementation,
 * imported into PQMagic in commit 00cca23.
 * No explicit license for this file was identified in the imported
 * submission. This modification notice does not assign a new license.
 */

/*
The software is provided by the Institute of Commercial Cryptography Standards
(ICCS), and is used for algorithm submissions in the Next-generation Commercial
Cryptographic Algorithms Program (NGCC).

ICCS doesn't represent or warrant that the operation of the software will be
uninterrupted or error-free in all cases. ICCS will take no responsibility for
the use of the software or the results thereof, if the software is used for any
other purposes.
*/

/* PQMagic hardened shared implementation; see hash/iccs. */
#include "auxfunc.h"
#include "../../../../hash/iccs/auxfunc_impl.h"
