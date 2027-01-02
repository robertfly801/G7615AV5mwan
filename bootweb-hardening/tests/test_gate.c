/* SPDX-License-Identifier: GPL-2.0 */
#include <stdio.h>
#include "gate.h"
static int failures, checks;
#define CHECK(cond, name) do { checks++; if (!(cond)) { failures++; printf("FAIL %s:%d %s\n", __FILE__, __LINE__, name); } } while (0)
int main(void){
 struct bw_gate g; enum bw_gate_op op; uint32_t token,mtd,len;
 const uint32_t owner=0xc0a80164U, other=0xc0a80165U;
 static const uint8_t omac[6]={2,0,0,0,0,0x64}, xmac[6]={2,0,0,0,0,0x65};
 bw_gate_init(&g);
 CHECK(bw_gate_status(&g,0,owner,omac,&op,&token)==BW_GATE_IDLE && token==0,"idle");
 /* No Reset/button: arm confirms immediately. */
 CHECK(bw_gate_arm(&g,1000,BW_OP_FLASH,0,100,0xdeadbeefU,owner,omac)==0,"arm");
 CHECK(bw_gate_status(&g,1000,owner,omac,&op,&token)==BW_GATE_CONFIRMED && token!=0,"arm auto-confirmed no button");
 CHECK(bw_gate_status(&g,1000,other,xmac,&op,&token)==BW_GATE_CONFIRMED && token==0,"token not to other");
 CHECK(bw_gate_arm(&g,1100,BW_OP_REBUILD,0,0,0,other,xmac)!=0,"other cannot preempt");
 bw_gate_status(&g,1100,owner,omac,&op,&token);
 CHECK(bw_gate_authorize(&g,1200,token^1U,owner,omac,0xdeadbeefU,&op,&mtd,&len)!=0,"wrong token");
 CHECK(bw_gate_authorize(&g,1200,token,owner,omac,0x12345678U,&op,&mtd,&len)!=0,"crc mismatch");
 CHECK(bw_gate_authorize(&g,1200,token,owner,omac,0xdeadbeefU,&op,&mtd,&len)==0 && op==BW_OP_FLASH && len==100,"authorize ok");
 CHECK(bw_gate_authorize(&g,1300,token,owner,omac,0xdeadbeefU,&op,&mtd,&len)!=0,"token single use");
 /* Confirm expiry still applies. */
 bw_gate_init(&g);
 CHECK(bw_gate_arm(&g,100000,BW_OP_BACKUP,3,0,0,owner,omac)==0,"arm backup");
 bw_gate_status(&g,100100,owner,omac,&op,&token);
 CHECK(bw_gate_authorize(&g,100000+BW_GATE_CONFIRM_MS+1,token,owner,omac,0,&op,&mtd,&len)!=0,"confirm expired");
 /* Auth-fail void, then re-arm works without button. */
 bw_gate_init(&g);
 bw_gate_arm(&g,300000,BW_OP_REBUILD,0,0,0,owner,omac);
 bw_gate_status(&g,300100,owner,omac,&op,&token);
 {int i; for(i=0;i<5;i++) bw_gate_authorize(&g,300200,token^0xffU,owner,omac,0,&op,&mtd,&len);}
 CHECK(bw_gate_status(&g,300300,owner,omac,&op,&token)==BW_GATE_IDLE,"5 fails void");
 CHECK(bw_gate_arm(&g,301000,BW_OP_REBUILD,0,0,0,owner,omac)==0,"rearm after void");
 CHECK(bw_gate_status(&g,301000,owner,omac,&op,&token)==BW_GATE_CONFIRMED && token!=0,"rearm auto-confirmed");
 /* Retained bindings: IP-spoof MAC, wrong owner, re-arm invalidation. */
 bw_gate_init(&g);
 bw_gate_arm(&g,400000,BW_OP_FLASH,0,10,0x11111111U,owner,omac);
 CHECK(bw_gate_status(&g,400100,owner,xmac,&op,&token)==BW_GATE_CONFIRMED && token==0,"ip-spoof no token");
 bw_gate_status(&g,400100,owner,omac,&op,&token);
 CHECK(bw_gate_authorize(&g,400200,token,owner,xmac,0x11111111U,&op,&mtd,&len)!=0,"ip-spoof cannot execute");
 CHECK(bw_gate_authorize(&g,400200,token,other,xmac,0x11111111U,&op,&mtd,&len)!=0,"wrong owner cannot execute");
 {uint32_t old=token; bw_gate_arm(&g,401000,BW_OP_REBUILD,0,0,0,owner,omac);
  CHECK(bw_gate_authorize(&g,401100,old,owner,omac,0,&op,&mtd,&len)!=0,"rearm invalidates old token");}
 /* Session informational: last armer, sliding. */
 CHECK(bw_gate_session_remaining_ms(&g,401100,owner,omac)>0,"session last armer");
 printf("test_gate: %d checks, %d failures\n",checks,failures);
 return failures?1:0;
}
