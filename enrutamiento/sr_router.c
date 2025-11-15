/**********************************************************************
 * file:  sr_router.c
 *
 * Descripción:
 *
 * Este archivo contiene todas las funciones que interactúan directamente
 * con la tabla de enrutamiento, así como el método de entrada principal
 * para el enrutamiento.
 *
 **********************************************************************/

#include <stdio.h>
#include <assert.h>
#include <stdlib.h>
#include <string.h>

#include "sr_if.h"
#include "sr_rt.h"
#include "sr_router.h"
#include "sr_protocol.h"
#include "sr_arpcache.h"
#include "sr_utils.h"
#include "sr_rip.h"

/*---------------------------------------------------------------------
 * Method: sr_init(void)
 * Scope:  Global
 *
 * Inicializa el subsistema de enrutamiento
 *
 *---------------------------------------------------------------------*/

void sr_init(struct sr_instance* sr)
{
    assert(sr);

    /* Inicializa la caché y el hilo de limpieza de la caché */
    sr_arpcache_init(&(sr->cache));

    /* Inicializa el subsistema RIP */
    sr_rip_init(sr);

    /* Inicializa los atributos del hilo */
    pthread_attr_init(&(sr->attr));
    pthread_attr_setdetachstate(&(sr->attr), PTHREAD_CREATE_JOINABLE);
    pthread_attr_setscope(&(sr->attr), PTHREAD_SCOPE_SYSTEM);
    pthread_attr_setscope(&(sr->attr), PTHREAD_SCOPE_SYSTEM);
    pthread_t thread;

    /* Hilo para gestionar el timeout del caché ARP */
    pthread_create(&thread, &(sr->attr), sr_arpcache_timeout, sr);

} /* -- sr_init -- */

/* ###################################### */

struct sr_rt *buscar_ip_en_tabla(struct sr_rt *rt, uint32_t ip_dst)
{
  /* entrada_rt representa la entrada de la tabla de enrutamiento que coincide
     con ip_dst y tiene el prefijo más largo */
  struct sr_rt* entrada_rt = NULL;
  struct sr_rt* iter = rt;
  
  while (iter != NULL) {
    /* ip_dst coincide con la ip de la entrada iter de la tabla? */
    int coinciden = (ntohl(iter->dest.s_addr) & ntohl(iter->mask.s_addr)) == (ip_dst & ntohl(iter->mask.s_addr));
    /* Coincide con más bits que entrada_rt? */
    int tiene_prefijo_mas_largo = entrada_rt == NULL || ntohl(entrada_rt->mask.s_addr) < ntohl(iter->mask.s_addr);

    if (coinciden && tiene_prefijo_mas_largo)
      entrada_rt = iter;

    iter = iter->next;
  }

  return entrada_rt;
}

/* para entender guiarse en el pseudo*/
/* Devuelve 1 si la MAC está en caché, 0 si no */
int buscarEnCache(uint32_t ip,
                  struct sr_instance *sr,
                  uint8_t mac_out[ETHER_ADDR_LEN],
                  uint8_t *packet,
                  unsigned int packet_len,
                  char *iface)
{
  struct sr_arpentry *entry = sr_arpcache_lookup(&sr->cache, ip);

  if (entry) {
    /* Carga la mac_out para devolverla */
    memcpy(mac_out, entry->mac, ETHER_ADDR_LEN);
    free(entry);
    return 1;
  } 
  struct sr_arpreq *req = sr_arpcache_queuereq(&sr->cache, ip, packet, packet_len, iface);
  handle_arpreq(sr, req);
  return 0;
}

/* ###################################### */


/* Envía un paquete ICMP de error */
void sr_send_icmp_error_packet(uint8_t type,
                              uint8_t code,
                              struct sr_instance *sr,
                              uint32_t ipDst,
                              uint8_t *ipPacket)
{  
  printf("******************************************\n");
  printf("Enviando ICMP:\n");

  /*obtengo la interfaz donde se envia el paquete*/
  sr_ethernet_hdr_t *eth_hdr_src = (sr_ethernet_hdr_t *) ipPacket;

  struct sr_rt *entrada_rt = buscar_ip_en_tabla(sr->routing_table, ipDst);

  if (entrada_rt == NULL) {
    printf("ERROR: No tengo la entrada\n");
    return;
  }

  struct sr_if *interfaz = sr_get_interface(sr, entrada_rt->interface);

  int len;
  uint8_t *paquete = NULL;
    
  /*si el error es tipo 3*/
  if (type == 3 || type == 11) {
    /*crear un paquete grande*/
    printf("Es tipo 3 o tipo 11\n");

    len = sizeof(sr_ethernet_hdr_t) + sizeof(sr_ip_hdr_t) + sizeof(sr_icmp_t3_hdr_t);
    paquete = (uint8_t *) malloc(len);
    
    /*creo un header icmp tipo 3*/
    sr_icmp_t3_hdr_t *icmpHdr = (sr_icmp_t3_hdr_t *) (paquete + sizeof(sr_ethernet_hdr_t) + sizeof(sr_ip_hdr_t));

    /*cargo los datos*/
    icmpHdr->icmp_type = type;
    icmpHdr->icmp_code = code;
    icmpHdr->unused = 0;
    icmpHdr->next_mtu = 0;
    memcpy(icmpHdr->data, ipPacket + sizeof(sr_ethernet_hdr_t), ICMP_DATA_SIZE);

    /*calculo el largo y hago el checksum*/
    uint16_t cksum = icmp3_cksum(icmpHdr, sizeof(sr_icmp_t3_hdr_t));
    icmpHdr->icmp_sum = cksum;
  } else {
    printf("Es Echo Reply/Request\n");
    sr_ip_hdr_t *ipHdr = (sr_ip_hdr_t *) (ipPacket + sizeof(sr_ethernet_hdr_t));
    len = sizeof(sr_ethernet_hdr_t) + ntohs(ipHdr->ip_len);

    paquete = (uint8_t *) malloc(len);
    memcpy(paquete, ipPacket, len);
    
    /*creo un header icmp*/
    sr_icmp_hdr_t *icmpHdr = (sr_icmp_hdr_t *) (paquete + sizeof(sr_ethernet_hdr_t) + sizeof(sr_ip_hdr_t));
    
    icmpHdr->icmp_type = 0;  /*echo reply*/ 
    icmpHdr->icmp_code = 0;
    icmpHdr->icmp_sum = 0;

    unsigned int icmp_len = len - sizeof(sr_ethernet_hdr_t) - sizeof(sr_ip_hdr_t);
    icmpHdr->icmp_sum = icmp_cksum(icmpHdr, icmp_len);

    sr_ip_hdr_t *ip_hdr = (sr_ip_hdr_t *)(paquete + sizeof(sr_ethernet_hdr_t));
    uint32_t temp = ip_hdr->ip_src;
    ip_hdr->ip_src = ip_hdr->ip_dst;
    ip_hdr->ip_dst = temp;

    ip_hdr->ip_sum = 0;
    ip_hdr->ip_sum = ip_cksum(ip_hdr, sizeof(sr_ip_hdr_t));
  }

  printf("Enviando paquete ICMP\n");

  /* creo un header ip */
  sr_ip_hdr_t *ipHdr = (sr_ip_hdr_t *) (paquete + sizeof(sr_ethernet_hdr_t));
  
  /* cargo datos ip */
  ipHdr->ip_v = 4;
  ipHdr->ip_hl = 5;
  ipHdr->ip_tos = 0;
  ipHdr->ip_p = 1;
  ipHdr->ip_src = interfaz->ip;
  ipHdr->ip_dst = htonl(ipDst);
  ipHdr->ip_ttl = 64;
  ipHdr->ip_off = htons(IP_DF);
  ipHdr->ip_id = 12345;
  ipHdr->ip_len = htons(len - sizeof(sr_ethernet_hdr_t));
  ipHdr->ip_sum = ip_cksum(ipHdr, sizeof(sr_ip_hdr_t));

  print_hdr_ip(paquete + sizeof(sr_ethernet_hdr_t));
  print_hdr_icmp(paquete + sizeof(sr_ethernet_hdr_t) + sizeof(sr_ip_hdr_t));

  /*cargo el cabezal ethernet */
  struct sr_ethernet_hdr *eth_hdr = (struct sr_ethernet_hdr *) paquete;
  eth_hdr->ether_type = htons(ethertype_ip);

  printf("%d\n", eth_hdr->ether_type);
  memcpy(eth_hdr->ether_shost, interfaz->addr, ETHER_ADDR_LEN);

  uint32_t ip_next_hop;
  if (entrada_rt->gw.s_addr == 0) {
    ip_next_hop = ipDst;
  } else {
    ip_next_hop = ntohl(entrada_rt->gw.s_addr);
  }

  uint8_t mac_next_hop[ETHER_ADDR_LEN];
  if (!buscarEnCache(ip_next_hop, sr, mac_next_hop, packet, len, interfaz->name)){
    return;
  }
  
  memcpy(eth_hdr->ether_dhost, mac_next_hop, ETHER_ADDR_LEN);
  sr_send_packet(sr, paquete, len, interfaz->name);
  free(paquete);
  printf("******************************************\n\n");
} /* -- sr_send_icmp_error_packet -- */


/* ###################################### */


void sr_handle_ip_packet(struct sr_instance *sr,
        uint8_t *packet /* lent */,
        unsigned int len,
        uint8_t *srcAddr,
        uint8_t *destAddr,
        char *interface /* lent */,
        sr_ethernet_hdr_t *eHdr) {

  /* Imprimo el cabezal IP */
  printf("******************************************\n");
  printf("Es un paquete IP:\n");
  print_hdr_ip(packet + sizeof(sr_ethernet_hdr_t));

  /*
  * COLOQUE ASÍ SU CÓDIGO
  * SUGERENCIAS:
  * - Obtener el cabezal IP y direcciones
  * - Verificar si el paquete es para una de mis interfaces o si hay una coincidencia en mi tabla de enrutamiento
  * - Si no es para una de mis interfaces y no hay coincidencia en la tabla de enrutamiento, enviar ICMP net unreachable
  * - Si es para mí, verificar si es un paquete ICMP echo request y responder con un echo reply
  * - Si es para mí o a la IP multicast de RIP, verificar si contiene un datagrama UDP y es destinado al puerto RIP, en ese caso pasarlo al subsistema RIP.
  * - Sino, verificar TTL, ARP y reenviar si corresponde (puede necesitar una solicitud ARP y esperar la respuesta)
  * - No olvide imprimir los mensajes de depuración
  */

  sr_ip_hdr_t *cabezal = (sr_ip_hdr_t*) (packet + sizeof(sr_ethernet_hdr_t));
  uint32_t ip_src = ntohl(cabezal->ip_src);
  uint32_t ip_dst = ntohl(cabezal->ip_dst);
  struct sr_if* hay_interfaz = sr_get_interface_given_ip(sr, htonl(ip_dst));

  /*entrada_rt representa la entrada de la tabla de enrutamiento que coincide
     con ip_dst y tiene el prefijo más largo */
  struct sr_rt* entrada_rt = buscar_ip_en_tabla(sr->routing_table, ip_dst);

  if (hay_interfaz == 0 && entrada_rt == NULL && ip_dst != RIP_IP) {
    printf("  No es para mí ni se para donde mandarlo\n");
    sr_send_icmp_error_packet(3, 0, sr, ip_src, packet);
  } else if (hay_interfaz != 0 || ip_dst == RIP_IP) {
    printf("  Es un paquete para mí, o para la multicast RIP\n");
    /* verifico echo request*/
    if (hay_interfaz != 0 && cabezal->ip_p == 1){ 
      printf("  - Es ICMP\n");
      sr_icmp_t3_hdr_t *icmp_hdr = (sr_icmp_t3_hdr_t *) (packet + sizeof(sr_ip_hdr_t) + sizeof(sr_ethernet_hdr_t));

      if (icmp_hdr->icmp_type == 8 && icmp_hdr->icmp_code == 0) {
        printf("  - Es echo request\n");
        /* echo reply*/
        sr_send_icmp_error_packet(0, 0, sr, ip_src, packet);
      }
    } else if (cabezal->ip_p == ip_protocol_udp) {
      printf("  - Es UDP\n");
      sr_udp_hdr_t *udp_hdr = (sr_udp_hdr_t *) (packet + sizeof(sr_ethernet_hdr_t) + sizeof(sr_ip_hdr_t));
      if (ntohs(udp_hdr->dst_port) == RIP_PORT) {
        int rip_off = sizeof(sr_ethernet_hdr_t) + sizeof(sr_ip_hdr_t) + sizeof(sr_udp_hdr_t);
        
        sr_handle_rip_packet(
          sr,
          packet,
          len,
          sizeof(sr_ethernet_hdr_t),
          rip_off,
          len - rip_off,
          interface
        );
      } else {
        printf("   - No es RIP\n");
        sr_send_icmp_error_packet(3, 3, sr, ip_src, packet);
      }
    } else {
      printf("   - Es TCP?\n");
      sr_send_icmp_error_packet(3, 3, sr, ip_src, packet);
    }
  } else {
    uint8_t TTL = cabezal->ip_ttl;
    uint8_t TTL_act = TTL - 1;

    if (TTL_act == 0){
      sr_send_icmp_error_packet(11, 0, sr, ip_src, packet);
    } else {
      cabezal->ip_ttl = TTL_act;
      cabezal->ip_sum = ip_cksum(cabezal, sizeof(sr_ip_hdr_t));

      struct sr_rt *entrada_rt = buscar_ip_en_tabla(sr->routing_table, ip_dst);
      struct sr_if *interfaz = sr_get_interface(sr, entrada_rt->interface);
      memcpy(eHdr->ether_shost, interfaz->addr, ETHER_ADDR_LEN);

      uint32_t ip_next_hop;
      if (entrada_rt->gw.s_addr == 0) {
        ip_next_hop = ip_dst;
      } else {
        ip_next_hop = ntohl(entrada_rt->gw.s_addr);
      }

      printf("Hay que reenviar el paquete\n");
      printf("Nuevo paquete:\n");
      print_hdr_ip((uint8_t *) cabezal);

      uint8_t mac_next_hop[ETHER_ADDR_LEN];
      if (!buscarEnCache(ip_next_hop, sr, mac_next_hop, packet, len, interfaz->name)){
        free(srcAddr);
        free(destAddr);
        return;
      }

      /* cuando la ip del proximo router gw esta en la cache */
      memcpy(eHdr->ether_dhost, mac_next_hop, ETHER_ADDR_LEN);
      sr_send_packet(sr, packet, len, interfaz->name);
    }
  }

  free(srcAddr);
  free(destAddr);
  printf("******************************************\n\n");
}
  

/* ###################################### */


/* Gestiona la llegada de un paquete ARP*/
void sr_handle_arp_packet(struct sr_instance *sr,
        uint8_t *packet /* lent */,
        unsigned int len,
        uint8_t *srcAddr,
        uint8_t *destAddr,
        char *interface /* lent */,
        sr_ethernet_hdr_t *eHdr) {

  /* Imprimo el cabezal ARP */
  printf("******************************************\n");
  printf("Es un paquete ARP:\n");
  print_hdr_arp(packet + sizeof(sr_ethernet_hdr_t));

  /* COLOQUE SU CÓDIGO AQUÍ
  
  SUGERENCIAS:
  - Verifique si se trata de un ARP request o ARP reply 
  - Si es una ARP request, antes de responder verifique si el mensaje consulta por la dirección MAC asociada a una dirección IP configurada en una interfaz del router
  - Si es una ARP reply, agregue el mapeo MAC->IP del emisor a la caché ARP y envíe los paquetes que hayan estado esperando por el ARP reply
  
  */
  sr_arp_hdr_t *cabezal = (sr_arp_hdr_t*) (packet + sizeof(sr_ethernet_hdr_t));
  /* si es request */
  if (ntohs(cabezal->ar_op) == arp_op_request) {

    uint32_t ip_dst = cabezal->ar_tip;
    /* pregunto si tengo la interfaz */
    struct sr_if* hay_interfaz = sr_get_interface_given_ip(sr, ip_dst);

    if (hay_interfaz != 0){
      /* intercambio la ip */
      uint32_t aux = cabezal->ar_sip;
      cabezal->ar_sip = cabezal->ar_tip;
      cabezal->ar_tip = aux;

      /*actualizo  el cabezal ethernet */
      struct sr_ethernet_hdr *eth_hdr = (struct sr_ethernet_hdr *) packet;
      memcpy(eth_hdr->ether_dhost, cabezal->ar_sha, ETHER_ADDR_LEN);
      memcpy(eth_hdr->ether_shost, hay_interfaz->addr, ETHER_ADDR_LEN);

      /*intercambio source por target*/
      memcpy(cabezal->ar_tha, cabezal->ar_sha, ETHER_ADDR_LEN);
      /*actualizo con mi direccion MAC*/
      memcpy(cabezal->ar_sha, hay_interfaz->addr, ETHER_ADDR_LEN);
      cabezal->ar_op = htons(arp_op_reply);
      
      printf("--- HEADER ENVIADO: \n");
      print_hdr_arp((uint8_t *) cabezal);

      sr_send_packet(sr, packet, len, interface);
    }
  /*si es reply*/
  } else {
    /* agrego a cache y recibo solicitud para mandar los paquetes */
    struct sr_arpreq *req = sr_arpcache_insert(&sr->cache, cabezal->ar_sha, ntohl(cabezal->ar_sip));
    if (req == NULL) {
      printf("ERROR: req == NULL\n");
    } else {
      printf("Enviando todos los paquetes en la cola\n");
      struct sr_packet *iter = (struct sr_packet *) req->packets;
      /* mando los paquetes que estaban en la solicitud */
      while (iter != NULL) {
        uint8_t *paquete = iter->buf;
        sr_ethernet_hdr_t *eth_hdr = (sr_ethernet_hdr_t *) paquete;
        memcpy(eth_hdr->ether_dhost, cabezal->ar_sha, ETHER_ADDR_LEN);

        printf("Enviando paquete:\n");
        print_hdr_eth(paquete);
        sr_send_packet(sr, paquete, iter->len, iter->iface);
        iter = iter->next;
      }
      printf("Todos los paquetes enviados\n");
      sr_arpreq_destroy(&sr->cache, req);
    }
  }
  free(srcAddr);
  free(destAddr);
  printf("******************************************\n\n");

}



/* ###################################### */


/*
* ***** A partir de aquí no debería tener que modificar nada ****
*/

/* Envía todos los paquetes IP pendientes de una solicitud ARP */
void sr_arp_reply_send_pending_packets(struct sr_instance *sr,
                                        struct sr_arpreq *arpReq,
                                        uint8_t *dhost,
                                        uint8_t *shost,
                                        struct sr_if *iface) {

  struct sr_packet *currPacket = arpReq->packets;
  sr_ethernet_hdr_t *ethHdr;
  uint8_t *copyPacket;

  while (currPacket != NULL) {
     ethHdr = (sr_ethernet_hdr_t *) currPacket->buf;
     memcpy(ethHdr->ether_shost, shost, sizeof(uint8_t) * ETHER_ADDR_LEN);
     memcpy(ethHdr->ether_dhost, dhost, sizeof(uint8_t) * ETHER_ADDR_LEN);

     copyPacket = malloc(sizeof(uint8_t) * currPacket->len);
     memcpy(copyPacket, ethHdr, sizeof(uint8_t) * currPacket->len);

     print_hdrs(copyPacket, currPacket->len);
     sr_send_packet(sr, copyPacket, currPacket->len, iface->name);
     free(copyPacket);
     currPacket = currPacket->next;
  }
}

/*---------------------------------------------------------------------
 * Method: sr_handlepacket(uint8_t* p,char* interface)
 * Scope:  Global
 *
 * This method is called each time the router receives a packet on the
 * interface.  The packet buffer, the packet length and the receiving
 * interface are passed in as parameters. The packet is complete with
 * ethernet headers.
 *
 * Note: Both the packet buffer and the character's memory are handled
 * by sr_vns_comm.c that means do NOT delete either.  Make a copy of the
 * packet instead if you intend to keep it around beyond the scope of
 * the method call.
 *
 *---------------------------------------------------------------------*/

void sr_handlepacket(struct sr_instance* sr,
        uint8_t * packet/* lent */,
        unsigned int len,
        char* interface/* lent */)
{
  assert(sr);
  assert(packet);
  assert(interface);

  printf("*** -> Received packet of length %d \n",len);

  /* Obtengo direcciones MAC origen y destino */
  sr_ethernet_hdr_t *eHdr = (sr_ethernet_hdr_t *) packet;
  uint8_t *destAddr = malloc(sizeof(uint8_t) * ETHER_ADDR_LEN);
  uint8_t *srcAddr = malloc(sizeof(uint8_t) * ETHER_ADDR_LEN);
  memcpy(destAddr, eHdr->ether_dhost, sizeof(uint8_t) * ETHER_ADDR_LEN);
  memcpy(srcAddr, eHdr->ether_shost, sizeof(uint8_t) * ETHER_ADDR_LEN);
  uint16_t pktType = ntohs(eHdr->ether_type);

  if (is_packet_valid(packet, len)) {
    if (pktType == ethertype_arp) {
      sr_handle_arp_packet(sr, packet, len, srcAddr, destAddr, interface, eHdr);
    } else if (pktType == ethertype_ip) {
      sr_handle_ip_packet(sr, packet, len, srcAddr, destAddr, interface, eHdr);
    }
  }

}/* end sr_ForwardPacket */