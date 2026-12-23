/*
    ettercap -- dissector mountd -- TCP 2049

    Copyright (C) ALoR & NaGA

    This program is free software; you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation; either version 2 of the License, or
    (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with this program; if not, write to the Free Software
    Foundation, Inc., 59 Temple Place - Suite 330, Boston, MA 02111-1307, USA.

*/

#include <ec.h>
#include <ec_decode.h>
#include <ec_dissect.h>
#include <ec_session.h>

/* globals */
typedef struct {
   u_int32 xid;
   u_int32 ver;
   u_char *rem_dir;
} mountd_session;

/* protos */
FUNC_DECODER(dissector_mountd);
void mountd_init(void);
static void mountd_session_free(void *data, size_t data_len);

/************************************************/

/*
 * this function is the initializer.
 * it adds the entry in the table of registered decoder
 */

void __init mountd_init(void)
{
   /* This is inserted into the dissectors' chain by the portmap dissector */
   dissect_add("mountd", APP_LAYER_TCP, 2049, dissector_mountd);
}

/*
 * called by session_free() to release the pointers in the session data.
 * the data itself is freed by session_free()
 */

static void mountd_session_free(void *data, size_t data_len)
{
   mountd_session *pe = (mountd_session *)data;

   /* don't complain about unused var */
   (void) data_len;

   if (pe)
      SAFE_FREE(pe->rem_dir);
}

FUNC_DECODER(dissector_mountd)
{
   DECLARE_DISP_PTR_END(ptr, end);
   u_int32 type, xid, proc, program, version, flen, cred, offs, i;
   size_t left;
   mountd_session *pe;
   struct ec_session *s = NULL;
   void *ident = NULL;
   char tmp[MAX_ASCII_ADDR_LEN];

   /* don't complain about unused var */
   (void) DECODE_DATA; 
   (void) DECODE_DATALEN;
   (void) DECODED_LEN;

   /* skip packets which are not useful */
   if (PACKET->DATA.len < 24)
      return NULL;
   
   DEBUG_MSG("mountd --> dissector_mountd");

   /* Offsets differs from TCP to UDP (?) */
   if (PACKET->L4.proto == NL_TYPE_TCP)
      ptr += 4;

   /*
    * Every offset and length below comes from the packet, so each read is
    * checked against the bytes left after the TCP record mark.
    */
   left = (size_t)(end - ptr);

   xid  = pntol(ptr);
   type = pntol(ptr + 4);

   /* CALL */
   if (FROM_CLIENT("mountd", PACKET)) {

      /* fixed header, credential and verifier headers, dirpath length */
      if (left < 44)
         return NULL;

      program = pntol(ptr + 12);
      version = pntol(ptr + 16);
      proc    = pntol(ptr + 20);

      if (type != 0 || program != 100005 || proc != 1 ) 
         return NULL;

      /* Take remote dir (with some checks) */	
      cred = pntol(ptr + 28);
      if (cred > left - 44)
         return NULL;
      flen  = pntol(ptr + 40 + cred);
      if (flen > 100 || flen > left - 44 - cred)
         return NULL;
	 
      dissect_create_session(&s, PACKET, DISSECT_CODE(dissector_mountd));
      SAFE_CALLOC(s->data, 1, sizeof(mountd_session));
      s->free = &mountd_session_free;
      pe = (mountd_session *)s->data;
      pe->xid = xid;
      pe->ver = version;
      SAFE_CALLOC(pe->rem_dir, 1, flen + 1);
      memcpy(pe->rem_dir, ptr + 44 + cred, flen); 
      session_put(s);
      
      return NULL;
   }

   /* REPLY */
   dissect_create_ident(&ident, PACKET, DISSECT_CODE(dissector_mountd));
   if (session_get(&s, ident, DISSECT_IDENT_LEN) == -E_NOTFOUND) {
      SAFE_FREE(ident);
      return NULL;
   }

   SAFE_FREE(ident);
   pe = (mountd_session *)s->data;

   PACKET->DISSECTOR.banner = strdup("mountd");

   /* Unsuccess or not a reply */
   if (!pe || !(pe->rem_dir) || pe->xid != xid || left < 28 || pntol(ptr + 24) != 0 || type != 1) 
      return NULL;

   /* Take the handle */
   if (pe->ver == 3) {
      if (left < 32)
         return NULL;
      flen = pntol(ptr + 28);
      if (flen > 64) 
         flen = 64;
      offs = 32;
   } else {
      flen = 32;
      offs = 28;
   }

   if (flen > left - offs)
      flen = left - offs;

   DISSECT_MSG("mountd : Server:%s Handle %s: [ ",
         ip_addr_ntoa(&PACKET->L3.src, tmp), pe->rem_dir);

   for (i=0; i<flen; i++) {
      if ((i*3)+1 > (flen*3)+10)
         break;
      DISSECT_MSG("%02x ", ptr[i + offs]);
   }
   
   DISSECT_MSG("]\n");

   dissect_wipe_session(PACKET, DISSECT_CODE(dissector_mountd));
   return NULL;
}


/* EOF */

// vim:ts=3:expandtab

