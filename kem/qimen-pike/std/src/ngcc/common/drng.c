/*
 * Modified by PQMagic Dev Team:
 *   - 2026-11: Delegate random-number generation to the shared hardened ICCS implementation. (6c7f559)
 *
 * Original: QIMEN-PIKE submission, incorporating PIKE and SQIsign.
 * Upstream license: Apache-2.0 at kem/qimen-pike/std/LICENSE;
 * retain component-specific notices and COPYING.LGPL for DPE.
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
#include "drng.h"
#include "../../../../../../hash/iccs/drng_impl.h"
