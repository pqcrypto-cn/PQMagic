/*
 * Modified by PQMagic Dev Team:
 *   - Adjust includes to the PQMagic shared hash, utility or configuration headers.
 *
 * Original: sphincs-alpha/sphincs-a (https://github.com/sphincs-alpha/sphincs-a),
 * ref/params.h.
 * SPHINCS-Alpha is developed by the PQMagic team.
 * Code reused from SPHINCS+ retains its original license terms
 * and attribution notices. See the SPHINCS+ license:
 * https://github.com/sphincs/sphincsplus/blob/master/LICENSE
 */

#define str(s) #s
#define xstr(s) str(s)

#include "config.h"
#include xstr(params/params-SPHINCS_A_MODE.h)

