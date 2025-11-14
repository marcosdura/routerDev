/*-----------------------------------------------------------------------------
 * File:  sr_rip.c
 * Date:  Mon Sep 22 23:15:59 GMT-3 2025 
 * Authors: Santiago Freire
 * Contact: sfreire@fing.edu.uy
 *
 * Description:
 *
 * Data structures and methods for handling RIP protocol
 *
 *---------------------------------------------------------------------------*/

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include <sys/time.h>
#include <arpa/inet.h>
#include "sr_router.h"
#include "sr_rt.h"
#include "sr_rip.h"

#include "sr_utils.h"

static pthread_mutex_t rip_metadata_lock = PTHREAD_MUTEX_INITIALIZER;

/* Dirección MAC de multicast para los paquetes RIP */
uint8_t rip_multicast_mac[6] = {0x01, 0x00, 0x5E, 0x00, 0x00, 0x09};

/* Función de validación de paquetes RIP */
int sr_rip_validate_packet(sr_rip_packet_t* packet, unsigned int len) {
    if (len < sizeof(sr_rip_packet_t)) {
        return 0;
    }

    if (packet->command != RIP_COMMAND_REQUEST && packet->command != RIP_COMMAND_RESPONSE) {
        return 0;
    }

    if (packet->version != RIP_VERSION) {
        return 0;
    }

    if (packet->zero != 0) {
        return 0;
    }

    unsigned int expected_len = sizeof(struct sr_rip_packet_t) +
                               ((len - sizeof(struct sr_rip_packet_t)) / sizeof(struct sr_rip_entry_t)) *
                               sizeof(struct sr_rip_entry_t);

    if (len != expected_len) {
        return 0;
    }

    return 1;
}


/* ###################################### */


int sr_rip_update_route(struct sr_instance* sr,
                        const struct sr_rip_entry_t* rte,
                        uint32_t src_ip,
                        const char* in_ifname)
{
    /*
     * Procesa una entrada RIP recibida por una interfaz.
     *

     *  - Si la métrica anunciada es >= 16:
     *      - Si ya existe una ruta coincidente aprendida desde el mismo vecino, marca la ruta
     *        como inválida, pone métrica a INFINITY y fija el tiempo de garbage collection.
     *      - Si no, ignora el anuncio de infinito.
     *  - Calcula la nueva métrica sumando el coste del enlace de la interfaz; si resulta >=16,
     *    descarta la actualización.
     *  - Si la ruta no existe, inserta una nueva entrada en la tabla de enrutamiento.
     *  - Si la entrada existe pero está inválida, la revive actualizando métrica, gateway,
     *    learned_from, interfaz y timestamps.
     *  - Si la entrada fue aprendida del mismo vecino:
     *      - Actualiza métrica/gateway/timestamps si cambian; si no, solo refresca el timestamp.
     *  - Si la entrada viene de otro origen:
     *      - Reemplaza la ruta si la nueva métrica es mejor.
     *      - Si la métrica es igual y el next-hop coincide, refresca la entrada.
     *      - En caso contrario (peor métrica o diferente camino), ignora la actualización.
     *  - Actualiza campos relevantes: metric, gw, route_tag, learned_from, interface,
     *    last_updated, valid y garbage_collection_time según corresponda.
     *
     * Valores de retorno:
     *  - -1: entrada inválida o fallo al obtener la interfaz.
     *  -  1: la tabla de rutas fue modificada (inserción/actualización/eliminación).
     *  -  0: no se realizaron cambios.
     *
     */
    //printf("==========================================\n");
    //printf("Actualizo entrada a la tabla:\n");

    int res = 0;
    
    uint32_t metrica_recibida = ntohl(rte->metric);
    uint32_t next_hop_recibido = ntohl(rte->next_hop);
    uint32_t ip_destino = ntohl(rte->ip);
    uint32_t mask_recibida = ntohl(rte->mask);
    uint32_t metrica_calculada = metrica_recibida + interfaz->cost;

    /*("    Métrica Recibida:   %u\n", metrica_recibida);
    printf("    IP destino:   ");
    print_addr_ip_int(ip_destino);
    printf("    Recibo desde:   ");
    print_addr_ip_int(ntohl(src_ip));*/

    pthread_mutex_lock(&rip_metadata_lock);
    //busco en la rt
    struct sr_rt *entry = buscar_ip_en_tabla(sr->routing_table, ip_destino);

    // Si la métrica calculada es >= 16
    if (metrica_calculada >= 16) {
        /*Si ya existe una ruta coincidente aprendida desde el mismo vecino, marca la ruta
          como inválida, pone métrica a INFINITY y fija el tiempo de garbage collection.*/
        if ((entry != NULL) && (entry->learned_from == src_ip)) {
            //printf("Metrica recibida mayor a 16, marco como invalida\n\n");
            entry->valid = 0;
            entry->metric = 16;
            entry->garbage_collection_time = 40;

            res = 1;
        }
    }

    struct sr_if* interfaz = sr_get_interface(sr, in_ifname);
    if (!interfaz) {
        /*printf("ERROR: No tengo la interfaz\n");
        printf("==========================================\n\n");*/
        pthread_mutex_unlock(&rip_metadata_lock);
        return res;
    }

    if (metrica_calculada < INFINITY) {
        /*printf("Metrica calculada menor a 16:   %u\n\n", metrica_calculada);*/
        // Si la ruta no existe
        if (entry == NULL) {
            //agrego una entrada
            //printf("    Agregando nueva entrada a la tabla:\n");
            sr_add_rt_entry(sr,
                            (struct in_addr) { htonl(ip_destino) },    /* destino */
                            (struct in_addr) { src_ip },               /* next-hop debe ser la del router por letra */
                            (struct in_addr) { htonl(mask_recibida) }, /* máscara */
                            in_ifname,             /* nombre de interfaz */
                            metrica_calculada,     /* métrica RIP */
                            0,                     /* etiqueta de ruta */
                            src_ip,                /* IP vecino origen */
                            time(NULL),            /* timestamp última actualización */
                            1,                     /* 1 si no expiró por timeout, 0 si expiró */
                            40);                   /* tiempo para medir en garbage collection */
            sr_print_routing_table(sr);
            res = 1;
        } 
        // Si la entrada existe pero está inválida
        else if ((entry != NULL) && (entry->valid == 0)) {
            /*printf("    Entrada existe pero está inválida\n");*/
            entry->valid = 1;
            entry->metric = metrica_calculada;
            entry->learned_from  = src_ip;
            entry->gw.s_addr  = src_ip;
            strcpy(entry->interface, in_ifname);
            entry->last_updated = time(NULL);

            res = 1;
        } 
        // Si la entrada fue aprendida del mismo vecino
        else if ((entry != NULL) && (entry->learned_from == src_ip)) {
            //printf("    Entrada aprendida del mismo vecino\n");
            if ((entry->metric != metrica_calculada) || (entry->gw.s_addr != src_ip)) {
                entry->metric = metrica_calculada;
                entry->gw.s_addr = src_ip;
                res = 1;
            } else {
                res = 0;
            }
            entry->last_updated = time(NULL);

        }
        //Si la entrada viene de otro origen
        else if ((entry != NULL) && (entry->learned_from != src_ip)) {
            /*printf("    Entrada viene de un origen distinto\n");*/
            // Reemplaza la ruta si la nueva métrica es mejor
            if (entry->metric > metrica_calculada) {
                //printf("    Metrica es mejor, actualizo\n");
                entry->gw.s_addr  = src_ip;
                entry->learned_from = src_ip;
                strcpy(entry->interface, in_ifname);
                
                //no lo dice pero creo que hay que actualizarlo
                entry->metric = metrica_calculada;
                entry->last_updated = time(NULL);

                res = 1;
            }
            // Si la métrica es igual y el next-hop coincide, refresca la entrada
            if ((entry->metric == metrica_calculada) && (ntohl(entry->gw.s_addr) == next_hop_recibido)) {
                //printf("    Metrica es igual y el next-hop coinciden, solo refresco\n");
                entry->last_updated = time(NULL);

                res = 0;
            }
        }
    }
    pthread_mutex_unlock(&rip_metadata_lock);
    
    if (res == 0) {
        //printf("No hubo cambios\n");
    }
    //printf("==========================================\n\n");
    return res;
}


/* ###################################### */


void triggered_update_imp_tabla(struct sr_instance* sr){
    if (RIP_TRIGGERED_UPDATES) {
        /*printf("==========================================\n");*
        printf("Enviando trigger update...\n");*/
        struct sr_if* iface = sr->if_list;
        while (iface != NULL) {
            sr_rip_send_response(sr, iface, RIP_IP);
            iface = iface->next;
        }
        /*printf("Final de la trigger update");
        printf("==========================================\n\n");*/
    }
}


/* ###################################### */


void sr_handle_rip_packet(struct sr_instance* sr,
                          const uint8_t* packet,
                          unsigned int pkt_len,
                          unsigned int ip_off,
                          unsigned int rip_off,
                          unsigned int rip_len,
                          const char* in_ifname)
{
    /*printf("==========================================\n");
    printf("Es un paquete RIP\n");*/
    sr_rip_packet_t* rip_packet = (struct sr_rip_packet_t*) (packet + rip_off);

    sr_ip_hdr_t* ip_hdr = (sr_ip_hdr_t *) (packet + ip_off);

    /* Validar paquete RIP */

    /* Si es un RIP_COMMAND_REQUEST, enviar respuesta por la interfaz donde llegó, se sugiere usar función auxiliar sr_rip_send_response */
    struct sr_if* interfaz = sr_get_interface(sr, in_ifname);

    if (rip_packet->command == 1){
        /* es esa ip? */
        /*printf("-> Es RIP request\n");*/
        sr_rip_send_response(sr, interfaz, ntohl(ip_hdr->ip_src));
    }
    /* Si no es un REQUEST, entonces es un RIP_COMMAND_RESPONSE. En caso que no sea un REQUEST o RESPONSE no pasa la validación. */
    else if (rip_packet->command == 2) {
        /*printf("-> Es RIP response\n");*/
        /* Procesar entries en el paquete de RESPONSE que llegó, se sugiere usar función auxiliar sr_rip_update_route */
        int num_entries = (rip_len - 4) / sizeof(sr_rip_entry_t);
        /*print_rip((uint8_t *) rip_packet, (rip_len - 4) / sizeof(sr_rip_entry_t));*/
        int i = 0;
        int huboCambio = 0;
        /* seria num entries o num entries + 1?*/
        while (i < num_entries) {
            huboCambio = ( sr_rip_update_route(sr, &rip_packet->entries[i], ip_hdr->ip_src /* Cambiar a host? */,in_ifname) ||huboCambio );
            i++;
        }
    
        /* Si hubo un cambio en la tabla, generar triggered update e imprimir tabla */
        if (huboCambio){
            printf("Hubo cambios, imprimiendo routing table:\n");
            print_routing_table(sr);
            triggered_update_imp_tabla(sr);
        }
    }
    /*printf("==========================================\n\n");*/
}


/* ###################################### */


void sr_rip_send_response(struct sr_instance* sr, struct sr_if* interfaz, uint32_t ipDst) {
    /*printf("==========================================\n");
    printf("Enviando response...\n");*/
    /* Reservar buffer para paquete completo con cabecera Ethernet */

    /* Calcular la cantidad de entradas de la tabla RIP necesarias */
    int rt_length = 0;
    sr_rip_entry_t entries[25];

    pthread_mutex_lock(&rip_metadata_lock);
    for (struct sr_rt *iter = sr->routing_table; iter != NULL || rt_length == 25; iter = iter->next) {
        // Solo incluir entradas válidas de la rt
        entries[rt_length].family_identifier = htons(2);
        entries[rt_length].route_tag = htons(iter->route_tag);
        entries[rt_length].ip = iter->dest.s_addr;
        entries[rt_length].mask = iter->mask.s_addr;
        entries[rt_length].next_hop = 0;

        if (!iter->valid) {
            entries[rt_length].metric = htonl(INFINITY);
        } else if (strcmp(iter->interface, interfaz->name) == 0
            && RIP_SPLIT_HORIZON) {
            entries[rt_length].metric = htonl(INFINITY);
        } else {
            entries[rt_length].metric = htonl(iter->metric);
        }

        rt_length++;
    }
    pthread_mutex_unlock(&rip_metadata_lock);
    
    int len = sizeof(sr_ethernet_hdr_t) + sizeof(sr_ip_hdr_t) + sizeof(sr_udp_hdr_t) + sizeof(sr_rip_packet_t) + sizeof(sr_rip_entry_t) * rt_length;
    uint8_t *paquete = malloc(len);
    
    /* Construir cabecera Ethernet */
    sr_ethernet_hdr_t *ethernet_hdr = (sr_ethernet_hdr_t *) paquete;
    memcpy(ethernet_hdr->ether_shost, interfaz->addr, ETHER_ADDR_LEN);
    ethernet_hdr->ether_type = htons(ethertype_ip);

    /* Construir cabecera IP */
    sr_ip_hdr_t *ip_hdr = (sr_ip_hdr_t *) (paquete + sizeof(sr_ethernet_hdr_t));
    ip_hdr->ip_v = 4;
    ip_hdr->ip_hl = 5;
    ip_hdr->ip_tos = 0;
    ip_hdr->ip_p = ip_protocol_udp;
    ip_hdr->ip_src = interfaz->ip;
    ip_hdr->ip_dst = htonl(ipDst);
    ip_hdr->ip_ttl = 1; /* RIP usa TTL=1 */
    ip_hdr->ip_off = htons(IP_DF);
    ip_hdr->ip_id = 12345;
    ip_hdr->ip_len = htons(len - sizeof(sr_ethernet_hdr_t));
    ip_hdr->ip_sum = ip_cksum(ip_hdr, sizeof(sr_ip_hdr_t));
    
    /* Construir cabecera UDP */
    sr_udp_hdr_t *udp_hdr = (sr_udp_hdr_t *) (paquete + sizeof(sr_ethernet_hdr_t) + sizeof(sr_ip_hdr_t));
    udp_hdr->src_port = htons(RIP_PORT);
    udp_hdr->dst_port = htons(RIP_PORT);
    /* El largo del datagrama es el del header UDP + el paquete RIP + rt_length entradas RIP */
    udp_hdr->length = htons(sizeof(sr_udp_hdr_t) + sizeof(sr_rip_packet_t) + sizeof(sr_rip_entry_t) * rt_length);
    udp_hdr->checksum = 0;
    
    /* Construir paquete RIP con las entradas de la tabla */
        /* Armar encabezado RIP de la respuesta */
        /* Recorrer toda la tabla de enrutamiento  */
        /* Considerar split horizon con poisoned reverse y rutas expiradas por timeout cuando corresponda */
        /* Normalizar métrica a rango RIP (1..INFINITY) */

        /* Armar la entrada RIP:
           - family=2 (IPv4)
           - route_tag desde la ruta
           - ip/mask toman los valores de la tabla
           - next_hop: siempre 0.0.0.0 */
    sr_rip_packet_t *rip_packet = (sr_rip_packet_t *) (paquete + sizeof(sr_ethernet_hdr_t) + sizeof(sr_ip_hdr_t) + sizeof(sr_udp_hdr_t));
    rip_packet->command = RIP_COMMAND_RESPONSE;
    rip_packet->version = RIP_VERSION;
    rip_packet->zero = 0;
    memcpy(rip_packet->entries, entries, rt_length * sizeof(sr_rip_entry_t));

    /* Calcular longitudes del paquete */
    /* ? */
    
    /* Calcular checksums */
    udp_hdr->checksum = udp_cksum(ip_hdr, udp_hdr, (uint8_t *) rip_packet);
        
    /*printf("Enviando RIP response:\n");
    print_hdr_ip((uint8_t *) ip_hdr);
    print_hdr_udp((uint8_t *) udp_hdr);
    print_rip((uint8_t *) rip_packet, rt_length);*/
    
    /* Enviar paquete */
    if (ipDst != RIP_IP) {
        uint8_t mac_next_hop[ETHER_ADDR_LEN];
        /* no esta la MAC en la cache */
        if (!buscarEnCache(ipDst, sr, mac_next_hop, paquete, len, interfaz->name)) {
            return;
        }
        memcpy(ethernet_hdr->ether_dhost, mac_next_hop, ETHER_ADDR_LEN);
    } else {
        memcpy(ethernet_hdr->ether_dhost, rip_multicast_mac, ETHER_ADDR_LEN);
    }

    sr_send_packet(sr, paquete, len, interfaz->name);
    free(paquete);
    /*printf("==========================================\n\n");*/

}


/* ###################################### */


void* sr_rip_send_requests(void* arg) {
    sleep(3); /* Esperar a que se inicialice todo */
    struct sr_instance* sr = arg;
    struct sr_if* interfaz;

    /*printf("==========================================\n");
    printf("Enviando requests...\n");*/

    /*Se envia un Request RIP por cada interfaz:*/ 
    for (interfaz = sr->if_list; interfaz != NULL; interfaz = interfaz->next) {
        /* Reservar buffer para paquete completo con cabecera Ethernet */
        int len = sizeof(sr_ethernet_hdr_t) + sizeof(sr_ip_hdr_t) + sizeof(sr_udp_hdr_t) + sizeof(sr_rip_packet_t) + sizeof(sr_rip_entry_t);
        uint8_t *paquete = malloc(len);
        
        /* Construir cabecera Ethernet */
        sr_ethernet_hdr_t *ethernet_hdr = (sr_ethernet_hdr_t *) paquete;
        memcpy(ethernet_hdr->ether_shost, interfaz->addr, ETHER_ADDR_LEN);
        memcpy(ethernet_hdr->ether_dhost, rip_multicast_mac, ETHER_ADDR_LEN);
        ethernet_hdr->ether_type = htons(ethertype_ip);

        /* Construir cabecera IP */
        sr_ip_hdr_t *ip_hdr = (sr_ip_hdr_t *) (paquete + sizeof(sr_ethernet_hdr_t));
        ip_hdr->ip_v = 4;
        ip_hdr->ip_hl = 5;
        ip_hdr->ip_tos = 0;
        ip_hdr->ip_p = ip_protocol_udp;
        ip_hdr->ip_src = interfaz->ip;
        ip_hdr->ip_dst = htonl(RIP_IP);
        ip_hdr->ip_ttl = 1; /* RIP usa TTL=1 */
        ip_hdr->ip_off = htons(IP_DF);
        ip_hdr->ip_id = 12345;
        ip_hdr->ip_len = htons(len - sizeof(sr_ethernet_hdr_t));
        ip_hdr->ip_sum = ip_cksum(ip_hdr, sizeof(sr_ip_hdr_t));
        
        /* Construir cabecera UDP */
        sr_udp_hdr_t *udp_hdr = (sr_udp_hdr_t *) (paquete + sizeof(sr_ethernet_hdr_t) + sizeof(sr_ip_hdr_t));
        udp_hdr->src_port = htons(RIP_PORT);
        udp_hdr->dst_port = htons(RIP_PORT);
        /* El largo del datagrama es el del header UDP + el paquete RIP + una entrada RIP */
        udp_hdr->length = htons(sizeof(sr_udp_hdr_t) + sizeof(sr_rip_packet_t) + sizeof(sr_rip_entry_t));
        udp_hdr->checksum = 0;

        sr_rip_packet_t *rip_packet = (sr_rip_packet_t *) (paquete + sizeof(sr_ethernet_hdr_t) + sizeof(sr_ip_hdr_t) + sizeof(sr_udp_hdr_t));
        rip_packet->command = RIP_COMMAND_REQUEST;
        rip_packet->version = RIP_VERSION;
        rip_packet->zero = 0;
        sr_rip_entry_t *entry = rip_packet->entries;

        /* El RFC dice: "If there is exactly one entry in the request, and it has an address
           family identifier of zero and a metric of infinity (i.e., 16), then this is a
           request to send the entire routing table" */
        entry->family_identifier = 0;
        entry->route_tag = 0;
        entry->ip = 0;
        entry->mask = 0;
        entry->next_hop = 0;
        entry->metric = INFINITY;

        /* Calcular longitudes del paquete */
        /* ? */
        
        /* Calcular checksums */
        udp_hdr->checksum = udp_cksum(ip_hdr, udp_hdr, (uint8_t *) rip_packet);
        
        /* Enviar paquete */
        sr_send_packet(sr, paquete, len, interfaz->name);
        /*printf("Enviado a través de %s\n", interfaz->name);*/
        free(paquete);
    }

    /*printf("==========================================\n\n");*/
    return NULL;
}


/* ###################################### */


/* Periodic advertisement thread */
void* sr_rip_periodic_advertisement(void* arg) {
    /*printf("Periodic advertisement:\n");*/

    
    struct sr_instance* sr = arg;

    sleep(2); // Esperar a que se inicialice todo
    
    // Agregar las rutas directamente conectadas
    /************************************************************************************/
    pthread_mutex_lock(&rip_metadata_lock);
    struct sr_if* int_temp = sr->if_list;
    while(int_temp != NULL)
    {
        struct in_addr ip;
        ip.s_addr = int_temp->ip;
        struct in_addr gw;
        gw.s_addr = 0x00000000;
        struct in_addr mask;
        mask.s_addr =  int_temp->mask;
        struct in_addr network;
        network.s_addr = ip.s_addr & mask.s_addr;
        uint8_t metric = int_temp->cost ? int_temp->cost : 1;

        for (struct sr_rt* it = sr->routing_table; it;) {
            if (it->dest.s_addr == network.s_addr && it->mask.s_addr == mask.s_addr) {
                struct sr_rt* aux = it;
                it = it->next;
                sr_del_rt_entry(&sr->routing_table, aux);
            } else {
                it = it->next;
            }
        }
        Debug("-> RIP: Adding the directly connected network [%s, ", inet_ntoa(network));
        Debug("%s] to the routing table\n", inet_ntoa(mask));
        sr_add_rt_entry(sr,
                        network,
                        gw,
                        mask,
                        int_temp->name,
                        metric,
                        0,
                        htonl(0),
                        time(NULL),
                        1,
                        0);
        int_temp = int_temp->next;
    }
    
    pthread_mutex_unlock(&rip_metadata_lock);
    Debug("\n-> RIP: Printing the forwarding table\n");
    /*print_routing_table(sr);*/
    /************************************************************************************/

    /* 
        Espera inicial de RIP_ADVERT_INTERVAL_SEC antes del primer envío.
        A continuación entra en un bucle infinito que, cada RIP_ADVERT_INTERVAL_SEC segundos,
        recorre la lista de interfaces (sr->if_list) y envía una respuesta RIP por cada una,
        utilizando la dirección de multicast definida (RIP_IP).
        Esto implementa el envío periódico de rutas (anuncios no solicitados) en RIPv2.
    */
    sleep(RIP_ADVERT_INTERVAL_SEC);
    while (1) {
        struct sr_if* interfaz = sr->if_list;
        while (interfaz != NULL){
            sr_rip_send_response(sr, interfaz, RIP_IP);
            interfaz = interfaz->next;
        }
        sleep(RIP_ADVERT_INTERVAL_SEC);

    }
    
    return NULL;
}


/* ###################################### */


/* Chequea las rutas y marca las que expiran por timeout */
void* sr_rip_timeout_manager(void* arg) {
    struct sr_instance* sr = arg;
    /*  - Bucle periódico que espera 1 segundo entre comprobaciones.
        - Recorre la tabla de enrutamiento y para cada ruta dinámica (aprendida de un vecino) que no se haya actualizado
        en el intervalo de timeout (RIP_TIMEOUT_SEC), marca la ruta como inválida, fija su métrica a
        INFINITY y anota el tiempo de inicio del proceso de garbage collection.
        - Si se detectan cambios, se desencadena una actualización (triggered update)
        hacia los vecinos y se actualiza/visualiza la tabla de enrutamiento.
        - Imprimir la tabla si hay cambios
        - Se debe usar el mutex rip_metadata_lock para proteger el acceso concurrente
          a la tabla de enrutamiento.
    */
    while(1) {
        int huboCambios = 0;
        pthread_mutex_lock(&rip_metadata_lock);
        struct sr_rt* tabla_enrut = sr->routing_table;
        while (tabla_enrut != NULL){
            if (tabla_enrut->learned_from != 0 && difftime(time(NULL),tabla_enrut->last_updated) >= RIP_TIMEOUT_SEC){
                huboCambios = 1;
                tabla_enrut->valid = 0;
                tabla_enrut->metric = INFINITY;
                tabla_enrut->garbage_collection_time = time(NULL);
            }
            tabla_enrut = tabla_enrut->next;
        }
        pthread_mutex_unlock(&rip_metadata_lock);


        if (huboCambios){
            /*printf("==========================================\n");
            printf("Hubo cambios en Timeout Manager\n");
<<<<<<< HEAD
            printf("==========================================\n\n");
            print_routing_table(sr);
=======
            printf("==========================================\n\n");*/
>>>>>>> 96b938ad55f7716567b97f18adf3b8b5aa06ac05
            triggered_update_imp_tabla(sr);
            /* falta actualizar tabla enrtutamiento*/
        }
        sleep(1);
    }

    return NULL;
}


/* ###################################### */


/* Chequea las rutas marcadas como garbage collection y las elimina si expira el timer */
void* sr_rip_garbage_collection_manager(void* arg) {
    struct sr_instance* sr = arg;
    /*
        - Bucle infinito que espera 1 segundo entre comprobaciones.
        - Recorre la tabla de enrutamiento y elimina aquellas rutas que:
            * estén marcadas como inválidas (valid == 0) y
            * lleven más tiempo en garbage collection que RIP_GARBAGE_COLLECTION_SEC
              (current_time >= garbage_collection_time + RIP_GARBAGE_COLLECTION_SEC).
        - Si se detectan eliminaciones, se imprime la tabla.
        - Se debe usar el mutex rip_metadata_lock para proteger el acceso concurrente
          a la tabla de enrutamiento.
    */

    while (1) {
        sleep(1);

        // semaforo deshabilitado
        pthread_mutex_lock(&rip_metadata_lock);

        struct sr_rt* actual = sr->routing_table;
        struct sr_rt* eliminar = NULL;

        time_t tiempo = time(NULL);
        int imprimir = 0;

        while (actual != NULL) {
            //* elimino las que estén marcadas como inválidas (valid == 0) y
            //* lleven más tiempo en garbage collection que RIP_GARBAGE_COLLECTION_SEC (current_time >= garbage_collection_time + RIP_GARBAGE_COLLECTION_SEC).
            if (actual->valid == 0 && (tiempo >= (actual->garbage_collection_time + RIP_GARBAGE_COLLECTION_SEC))) {
                // hay que imprimir la tabla
                imprimir = 1;
                eliminar = actual;
                actual = actual->next;

                /*printf("==========================================\n");
                printf("Garbage Collector eliminando ruta...\n");
                printf("    Datos de la ruta: \n");
                printf("        Metrica: %u\n", eliminar->metric);
                printf("        Es valida: %u\n", eliminar->valid);
                printf("        Aprendi de: %u\n", eliminar->learned_from);
                printf("==========================================\n\n");*/

                // eliminar la entrada de la tabla
                sr_del_rt_entry(&sr->routing_table, eliminar);
            }
            // no hay que eliminar entonces actualizo puntero
            else {
                actual = actual->next;
            }
        }

        //si hubo actualizaciones, imprimimos la tabla 
        if (imprimir) {
            /*sr_print_routing_table(sr);*/
        }

        // semaforo habilitado
        pthread_mutex_unlock(&rip_metadata_lock);
    }

    return NULL;
}


/* ###################################### */


/* Inicialización subsistema RIP */
int sr_rip_init(struct sr_instance* sr) {
    /* Inicializar mutex */
    if(pthread_mutex_init(&sr->rip_subsys.lock, NULL) != 0) {
        printf("RIP: Error initializing mutex\n");
        return -1;
    }

    /* Iniciar hilo avisos periódicos */
    if(pthread_create(&sr->rip_subsys.thread, NULL, sr_rip_periodic_advertisement, sr) != 0) {
        printf("RIP: Error creating advertisement thread\n");
        pthread_mutex_destroy(&sr->rip_subsys.lock);
        return -1;
    }

    /* Iniciar hilo timeouts */
    pthread_t timeout_thread;
    if(pthread_create(&timeout_thread, NULL, sr_rip_timeout_manager, sr) != 0) {
        printf("RIP: Error creating timeout thread\n");
        pthread_cancel(sr->rip_subsys.thread);
        pthread_mutex_destroy(&sr->rip_subsys.lock);
        return -1;
    }

    /* Iniciar hilo garbage collection */
    pthread_t garbage_collection_thread;
    if(pthread_create(&garbage_collection_thread, NULL, sr_rip_garbage_collection_manager, sr) != 0) {
        printf("RIP: Error creating garbage collection thread\n");
        pthread_cancel(sr->rip_subsys.thread);
        pthread_mutex_destroy(&sr->rip_subsys.lock);
        return -1;
    }

    /* Iniciar hilo requests */
    pthread_t requests_thread;
    if(pthread_create(&requests_thread, NULL, sr_rip_send_requests, sr) != 0) {
        printf("RIP: Error creating requests thread\n");
        pthread_cancel(sr->rip_subsys.thread);
        pthread_mutex_destroy(&sr->rip_subsys.lock);
        return -1;
    }

    return 0;
}

