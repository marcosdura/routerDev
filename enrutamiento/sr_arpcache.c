#include <netinet/in.h>
#include <stdlib.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>
#include <pthread.h>
#include <sched.h>
#include <string.h>
#include "sr_arpcache.h"
#include "sr_router.h"
#include "sr_if.h"
#include "sr_rt.h"
#include "sr_protocol.h"
#include "sr_utils.h"

/*
	Envía una solicitud ARP.
*/
void sr_arp_request_send(struct sr_instance *sr, uint32_t ip) {


  printf("$$$ -> Send ARP request.\n");

  /* 
  * COLOQUE AQÍ SU CÓDIGO
  * SUGERENCIAS: 
  * - Construya el cabezal Ethernet y agregue dirección de destino de broadcast
  * - Envíe la solicitud ARP desde la interfaz conectada a la subred de la IP
  *   cuya MAC se desea conocer
  * - Agregue la dirección de origen y el tipo de paquete
  * - Construya el cabezal ARP y envíe el paquete
  */

  /* Obtener la interfaz por la que se va a enviar el paquete */
  struct sr_rt *entrada_rt = buscar_ip_en_tabla(sr->routing_table, ip);
  struct sr_if *interfaz = sr_get_interface(sr, entrada_rt->interface);

  /* Crear un paquete con suficiente espacio para el header Ethernet y ARP */
  int largo_paquete = sizeof(sr_ethernet_hdr_t) + sizeof(sr_arp_hdr_t);
  uint8_t *paquete = (uint8_t *) malloc(largo_paquete);

  /* El paquete empieza con el header Ethernet,
     sizeof(sr_ethernet_hdr_t) bytes después debe estar el heder ARP */
  sr_ethernet_hdr_t *ethernet_hdr = (sr_ethernet_hdr_t *) paquete;
  sr_arp_hdr_t *arp_hdr = (sr_arp_hdr_t *) (paquete + sizeof(sr_ethernet_hdr_t));
  
  /* Cargar cabezal Ethernet */

  /* El tipo Ethernet del paquete es ARP */
  ethernet_hdr->ether_type = htons(ethertype_arp);
  /* La dirección Ethernet de origen es la de la interfaz por la que se debe
     mandar el paquete */
  memcpy(ethernet_hdr->ether_shost, interfaz->addr,
         ETHER_ADDR_LEN * sizeof(unsigned char));
  /* La dirección Ethernet de destino es broadcast:
     Se debe asignar ethernet_hdr->ether_dhost a que sea todo unos,
     en cada entrada del arreglo */
  int i;
  for (i = 0; i < ETHER_ADDR_LEN; i++)
    ethernet_hdr->ether_dhost[i] =  0xFF;

  /* Cargar cabezal ARP */

  /* El paquete ARP usa Ethernet */
  arp_hdr->ar_hrd = htons(arp_hrd_ethernet);
  /* La dirección que se busca es de tipo IPv4 */
  arp_hdr->ar_pro = htons(ethertype_ip);
  /* Las direcciones Ethernet tienen ETHER_ADDR_LEN bytes */
  arp_hdr->ar_hln = ETHER_ADDR_LEN;
  /* Las direcciones IPv4 tienen 4 bytes */
  arp_hdr->ar_pln = 4;
  /* El paquete es un ARP request */
  arp_hdr->ar_op = htons(arp_op_request);
  /* Copiar la dirección Ethernet origen */
  memcpy(arp_hdr->ar_sha, ethernet_hdr->ether_shost,
         ETHER_ADDR_LEN * sizeof(unsigned char));
  /* Copiar la dirección Ethernet destino */
  for (i = 0; i < ETHER_ADDR_LEN; i++)
    arp_hdr->ar_tha[i] =  0xFF;
  /* El paquete se envía con IP origen igual al de la interfaz */
  arp_hdr->ar_sip = interfaz->ip;
  /* El paquete va hacia la dirección ip. */
  arp_hdr->ar_tip = htonl(ip);

  /* Imprimir paquete entero */
  print_hdr_eth((uint8_t *) ethernet_hdr);
  print_hdr_arp((uint8_t *) arp_hdr);

  /* Enviar paquete */
  sr_send_packet(sr, paquete, largo_paquete, interfaz->name);
  
  printf("$$$ -> Send ARP request processing complete.\n");
}

/*
  Para cada solicitud enviada, se verifica si se debe enviar otra solicitud o descartar la solicitud ARP.
  Si pasó más de un segundo desde que se envió la última solicitud, se envía otra, siempre y cuando no se haya enviado más de cinco veces.
  Si se envió más de 5 veces, se debe descartar la solicitud ARP y enviar un ICMP host unreachable.
  
  SUGERENCIAS:
  - la cola de solicitudes ARP se encuentra en sr->cache.requests, investigue la estructura y sus campos, junto a sus estructuras cuando corresponda
  - investigue el uso de tipos de datos de tiempo y sus funciones asociadas en C
  - no olvide actualizar los campos de la solicitud luego de reenviarla
*/
void handle_arpreq(struct sr_instance *sr, struct sr_arpreq *req) {
    /* COLOQUE SU CÓDIGO AQUÍ */
    time_t now;
    time(&now); 
    /* Si pasó más de un segundo */
    if (difftime(now, req->sent) >= 1.0) {
        
        /* si no se mando mas de 5 veces se manda denuevo y se actualizan los parametros */
        if (req->times_sent < 5 ){

            sr_arp_request_send(sr, req->ip);
            req->times_sent++;
            req->sent = 0;
        } else {
            host_unreachable(sr, req); /* envía ICMP a los paquetes pendientes */
            sr_arpreq_destroy(&sr->cache, req); /* destruye la solicitud */
        }
    }
}

/* Envía un mensaje ICMP host unreachable a los emisores de los paquetes esperando en la cola de una solicitud ARP */
void host_unreachable(struct sr_instance *sr, struct sr_arpreq *req) {
    /* COLOQUE SU CÓDIGO AQUÍ */

    /* tomamos los paquetes que estan en la cola */
    struct sr_packet *packet = req->packets;
    
    /* para todos los paquetes envio el mensaje de error */
    while (packet != NULL) {

        /* tomo el header ip del paquete (sacando el header de ethernet) */
        sr_ip_hdr_t *ip_hdr = (sr_ip_hdr_t *)(packet->buf + sizeof(sr_ethernet_hdr_t));
        
        /* tomo la ip de donde vino el paquete */
        uint32_t dst_ip = ntohl(ip_hdr->ip_src);
        
        /* mando el paquete con los datos. El tipo es 3 y el codigo es 1 */
        sr_send_icmp_error_packet(3,
                              1,
                              sr,
                              dst_ip,
                              (uint8_t *) ip_hdr);
        

        packet = packet->next;
    } 
}

/* NO DEBERÍA TENER QUE MODIFICAR EL CÓDIGO A PARTIR DE AQUÍ. */

/*
  This function gets called every second. For each request sent out, we keep
  checking whether we should resend an request or destroy the arp request.
  See the comments in the header file for an idea of what it should look like.
*/
void sr_arpcache_sweepreqs(struct sr_instance *sr) {
    struct sr_arpreq *currReq = sr->cache.requests;
    struct sr_arpreq *nextReq;

    while (currReq != NULL)
    {
        nextReq = currReq->next;
        handle_arpreq(sr, currReq);
        currReq = nextReq;
    }
}

/* Checks if an IP->MAC mapping is in the cache. IP is in network byte order.
   You must free the returned structure if it is not NULL. */
struct sr_arpentry *sr_arpcache_lookup(struct sr_arpcache *cache, uint32_t ip) {
    pthread_mutex_lock(&(cache->lock));
    
    struct sr_arpentry *entry = NULL, *copy = NULL;
    
    int i;
    for (i = 0; i < SR_ARPCACHE_SZ; i++) {
        if ((cache->entries[i].valid) && (cache->entries[i].ip == ip)) {
            entry = &(cache->entries[i]);
        }
    }
    
    /* Must return a copy b/c another thread could jump in and modify
       table after we return. */
    if (entry) {
        copy = (struct sr_arpentry *) malloc(sizeof(struct sr_arpentry));
        memcpy(copy, entry, sizeof(struct sr_arpentry));
    }
        
    pthread_mutex_unlock(&(cache->lock));
    
    return copy;
}

/* Adds an ARP request to the ARP request queue. If the request is already on
   the queue, adds the packet to the linked list of packets for this sr_arpreq
   that corresponds to this ARP request. You should free the passed *packet.
   
   A pointer to the ARP request is returned; it should not be freed. The caller
   can remove the ARP request from the queue by calling sr_arpreq_destroy. */
struct sr_arpreq *sr_arpcache_queuereq(struct sr_arpcache *cache,
                                       uint32_t ip,
                                       uint8_t *packet,           /* borrowed */
                                       unsigned int packet_len,
                                       char *iface)
{
    pthread_mutex_lock(&(cache->lock));
    
    struct sr_arpreq *req;
    for (req = cache->requests; req != NULL; req = req->next) {
        if (req->ip == ip) {
            break;
        }
    }
    
    /* If the IP wasn't found, add it */
    if (!req) {
        req = (struct sr_arpreq *) calloc(1, sizeof(struct sr_arpreq));
        req->ip = ip;
        req->next = cache->requests;
        req->iface = iface;
        cache->requests = req;
    }
    
    /* Add the packet to the list of packets for this request */
    if (packet && packet_len && iface) {
        struct sr_packet *new_pkt = (struct sr_packet *)malloc(sizeof(struct sr_packet));
        
        new_pkt->buf = (uint8_t *)malloc(packet_len);
        memcpy(new_pkt->buf, packet, packet_len);
        new_pkt->len = packet_len;
		new_pkt->iface = (char *)malloc(sr_IFACE_NAMELEN);
        strncpy(new_pkt->iface, iface, sr_IFACE_NAMELEN);
        new_pkt->next = req->packets;
        req->packets = new_pkt;
    }
    
    pthread_mutex_unlock(&(cache->lock));
    
    return req;
}

/* This method performs two functions:
   1) Looks up this IP in the request queue. If it is found, returns a pointer
      to the sr_arpreq with this IP. Otherwise, returns NULL.
   2) Inserts this IP to MAC mapping in the cache, and marks it valid. */
struct sr_arpreq *sr_arpcache_insert(struct sr_arpcache *cache,
                                     unsigned char *mac,
                                     uint32_t ip)
{
    pthread_mutex_lock(&(cache->lock));
    
    struct sr_arpreq *req, *prev = NULL, *next = NULL; 
    for (req = cache->requests; req != NULL; req = req->next) {
        if (req->ip == ip) {            
            if (prev) {
                next = req->next;
                prev->next = next;
            } 
            else {
                next = req->next;
                cache->requests = next;
            }
            
            break;
        }
        prev = req;
    }
    
    int i;
    for (i = 0; i < SR_ARPCACHE_SZ; i++) {
        if (!(cache->entries[i].valid))
            break;
    }
    
    if (i != SR_ARPCACHE_SZ) {
        memcpy(cache->entries[i].mac, mac, 6);
        cache->entries[i].ip = ip;
        cache->entries[i].added = time(NULL);
        cache->entries[i].valid = 1;
    }
    
    pthread_mutex_unlock(&(cache->lock));
    
    return req;
}

/* Frees all memory associated with this arp request entry. If this arp request
   entry is on the arp request queue, it is removed from the queue. */
void sr_arpreq_destroy(struct sr_arpcache *cache, struct sr_arpreq *entry) {
    pthread_mutex_lock(&(cache->lock));
    
    if (entry) {
        struct sr_arpreq *req, *prev = NULL, *next = NULL; 
        for (req = cache->requests; req != NULL; req = req->next) {
            if (req == entry) {                
                if (prev) {
                    next = req->next;
                    prev->next = next;
                } 
                else {
                    next = req->next;
                    cache->requests = next;
                }
                
                break;
            }
            prev = req;
        }
        
        struct sr_packet *pkt, *nxt;
        
        for (pkt = entry->packets; pkt; pkt = nxt) {
            nxt = pkt->next;
            if (pkt->buf)
                free(pkt->buf);
            if (pkt->iface)
                free(pkt->iface);
            free(pkt);
        }
        
        free(entry);
    }
    
    pthread_mutex_unlock(&(cache->lock));
}

/* Prints out the ARP table. */
void sr_arpcache_dump(struct sr_arpcache *cache) {
    fprintf(stderr, "\nMAC            IP         ADDED                      VALID\n");
    fprintf(stderr, "-----------------------------------------------------------\n");
    
    int i;
    for (i = 0; i < SR_ARPCACHE_SZ; i++) {
        struct sr_arpentry *cur = &(cache->entries[i]);
        unsigned char *mac = cur->mac;
        fprintf(stderr, "%.1x%.1x%.1x%.1x%.1x%.1x   %.8x   %.24s   %d\n", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], ntohl(cur->ip), ctime(&(cur->added)), cur->valid);
    }
    
    fprintf(stderr, "\n");
}

/* Initialize table + table lock. Returns 0 on success. */
int sr_arpcache_init(struct sr_arpcache *cache) {  
    /* Seed RNG to kick out a random entry if all entries full. */
    srand(time(NULL));
    
    /* Invalidate all entries */
    memset(cache->entries, 0, sizeof(cache->entries));
    cache->requests = NULL;
    
    /* Acquire mutex lock */
    pthread_mutexattr_init(&(cache->attr));
    pthread_mutexattr_settype(&(cache->attr), PTHREAD_MUTEX_RECURSIVE);
    int success = pthread_mutex_init(&(cache->lock), &(cache->attr));
    
    return success;
}

/* Destroys table + table lock. Returns 0 on success. */
int sr_arpcache_destroy(struct sr_arpcache *cache) {
    return pthread_mutex_destroy(&(cache->lock)) && pthread_mutexattr_destroy(&(cache->attr));
}

/* Thread which sweeps through the cache and invalidates entries that were added
   more than SR_ARPCACHE_TO seconds ago. */
void *sr_arpcache_timeout(void *sr_ptr) {
    struct sr_instance *sr = sr_ptr;
    struct sr_arpcache *cache = &(sr->cache);
    
    while (1) {
        sleep(1.0);
        
        pthread_mutex_lock(&(cache->lock));
    
        time_t curtime = time(NULL);
        
        int i;    
        for (i = 0; i < SR_ARPCACHE_SZ; i++) {
            if ((cache->entries[i].valid) && (difftime(curtime,cache->entries[i].added) > SR_ARPCACHE_TO)) {
                cache->entries[i].valid = 0;
            }
        }
        
        sr_arpcache_sweepreqs(sr);

        pthread_mutex_unlock(&(cache->lock));
    }
    
    return NULL;
}

