#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include "sr_protocol.h"
#include "sr_utils.h"

#include "sr_router.h"
#include "sr_rt.h"
#include "sr_rip.h"


uint16_t cksum (const void *_data, int len) {
  const uint8_t *data = _data;
  uint32_t sum;

  for (sum = 0;len >= 2; data += 2, len -= 2)
    sum += data[0] << 8 | data[1];
  if (len > 0)
    sum += data[0] << 8;
  while (sum > 0xffff)
    sum = (sum >> 16) + (sum & 0xffff);
  sum = htons (~sum);
  return sum ? sum : 0xffff;
}

uint32_t ip_cksum (sr_ip_hdr_t *ipHdr, int len) {
    uint16_t currChksum, calcChksum;

    currChksum = ipHdr->ip_sum; 
    ipHdr->ip_sum = 0;
    calcChksum = cksum(ipHdr, len);
    ipHdr->ip_sum = currChksum;    

    return calcChksum;
}

uint32_t icmp_cksum (sr_icmp_hdr_t *icmpHdr, int len) {
    uint16_t currChksum, calcChksum;

    currChksum = icmpHdr->icmp_sum; 
    icmpHdr->icmp_sum = 0;
    calcChksum = cksum(icmpHdr, len);
    icmpHdr->icmp_sum = currChksum;

    return calcChksum;
}

uint32_t icmp3_cksum(sr_icmp_t3_hdr_t *icmp3Hdr, int len) {
    uint16_t currChksum, calcChksum;

    currChksum = icmp3Hdr->icmp_sum;
    icmp3Hdr->icmp_sum = 0;
    calcChksum = cksum(icmp3Hdr, len);
    icmp3Hdr->icmp_sum = currChksum;
    
    return calcChksum;
}

int is_packet_valid(uint8_t *packet /* lent */,
    unsigned int len) {

  int cumulative_sz = sizeof(sr_ethernet_hdr_t);
  sr_ethernet_hdr_t *eHdr = (sr_ethernet_hdr_t *) packet;
    
  printf("*** -> Perform validation on the packet.\n");

  if (eHdr->ether_type == htons(ethertype_arp)) {
    printf("**** -> Validate ARP packet.\n");
    cumulative_sz += sizeof(sr_arp_hdr_t);
    if (len < cumulative_sz) {
       printf("***** -> Invalid packet length.\n");
       return 0;
    }
  } else if (eHdr->ether_type == htons(ethertype_ip)) {
    printf("**** -> Validate IP packet.\n");
    sr_ip_hdr_t *ipHdr = (sr_ip_hdr_t *) (packet + cumulative_sz);
    cumulative_sz += sizeof(sr_ip_hdr_t);

    if (len < cumulative_sz) {
      printf("***** -> Invalid packet length.\n");
      return 0;
    }

    if (ip_cksum(ipHdr, sizeof(sr_ip_hdr_t)) != ipHdr->ip_sum) {
      printf("***** -> IP packet checksum is incorrect.\n");
      return 0;
    }

    if (ipHdr->ip_p == ip_protocol_icmp) {
      printf("***** -> IP packet is ICMP packet. Validate ICMP packet.\n");
      int icmpOffset = cumulative_sz;
      sr_icmp_hdr_t *icmpHdr = (sr_icmp_hdr_t *) (packet + cumulative_sz);
      cumulative_sz += sizeof(sr_icmp_hdr_t);

      if (len < cumulative_sz) {
        printf("***** -> Invalid packet length.\n");
        return 0;
      }

      if (icmp_cksum(icmpHdr, len - icmpOffset) != icmpHdr->icmp_sum) {
        printf("****** -> ICMP packet checksum is incorrect.\n");
        return 0;
      }
    } else if (ipHdr->ip_p == ip_protocol_udp) {
      unsigned int udp_off = sizeof(sr_ethernet_hdr_t) + sizeof(sr_ip_hdr_t);
      struct sr_udp_hdr* udp_hdr = (struct sr_udp_hdr*)(packet + udp_off);
      if (udp_hdr->checksum != 0) {
          struct sr_udp_hdr udp_tmp = *udp_hdr;
          udp_tmp.checksum = 0;
          const uint8_t* udp_payload = packet + udp_off + sizeof(struct sr_udp_hdr);
          uint16_t calc = udp_cksum(ipHdr, &udp_tmp, udp_payload);
          if (calc != udp_hdr->checksum) {
              printf("****** -> UDP checksum error\n");
              return 0;
          }
      } 
    } else {
      printf("***** -> IP packet is of unknown protocol. No further validation is required.\n");
      return 1;
    }    
  }
  printf("*** -> Packet validation complete. Packet is valid.\n");
  return 1;
}

/* Helper function for sr_arp_request_send to generate
   broadcast MAC address. */ 
uint8_t *generate_ethernet_addr(uint8_t x) {
    uint8_t *mac = malloc(sizeof(uint8_t) * ETHER_ADDR_LEN);
    int i;
    for (i = 0; i < ETHER_ADDR_LEN; i++) {
        mac[i] = x;
    }
    return mac;
}

uint16_t ethertype(uint8_t *buf) {
  sr_ethernet_hdr_t *ehdr = (sr_ethernet_hdr_t *)buf;
  return ntohs(ehdr->ether_type);
}

uint8_t ip_protocol(uint8_t *buf) {
  sr_ip_hdr_t *iphdr = (sr_ip_hdr_t *)(buf);
  return iphdr->ip_p;
}


/* Prints out formatted Ethernet address, e.g. 00:11:22:33:44:55 */
void print_addr_eth(uint8_t *addr) {
  int pos = 0;
  uint8_t cur;
  for (; pos < ETHER_ADDR_LEN; pos++) {
    cur = addr[pos];
    if (pos > 0)
      fprintf(stderr, ":");
    fprintf(stderr, "%02X", cur);
  }
  fprintf(stderr, "\n");
}

/* Prints out IP address as a string from in_addr */
void print_addr_ip(struct in_addr address) {
  char buf[INET_ADDRSTRLEN];
  if (inet_ntop(AF_INET, &address, buf, 100) == NULL)
    fprintf(stderr,"inet_ntop error on address conversion\n");
  else
    fprintf(stderr, "%s\n", buf);
}

/* Prints out IP address from integer value */
void print_addr_ip_int(uint32_t ip) {
  uint32_t curOctet = ip >> 24;
  fprintf(stderr, "%d.", curOctet);
  curOctet = (ip << 8) >> 24;
  fprintf(stderr, "%d.", curOctet);
  curOctet = (ip << 16) >> 24;
  fprintf(stderr, "%d.", curOctet);
  curOctet = (ip << 24) >> 24;
  fprintf(stderr, "%d\n", curOctet);
}


/* Prints out fields in Ethernet header. */
void print_hdr_eth(uint8_t *buf) {
  sr_ethernet_hdr_t *ehdr = (sr_ethernet_hdr_t *)buf;
  fprintf(stderr, "ETHERNET header:\n");
  fprintf(stderr, "\tdestination: ");
  print_addr_eth(ehdr->ether_dhost);
  fprintf(stderr, "\tsource: ");
  print_addr_eth(ehdr->ether_shost);
  fprintf(stderr, "\ttype: %d\n", ntohs(ehdr->ether_type));
}

/* Prints out fields in IP header. */
void print_hdr_ip(uint8_t *buf) {
  sr_ip_hdr_t *iphdr = (sr_ip_hdr_t *)(buf);
  fprintf(stderr, "IP header:\n");
  fprintf(stderr, "\tversion: %d\n", iphdr->ip_v);
  fprintf(stderr, "\theader length: %d\n", iphdr->ip_hl);
  fprintf(stderr, "\ttype of service: %d\n", iphdr->ip_tos);
  fprintf(stderr, "\tlength: %d\n", ntohs(iphdr->ip_len));
  fprintf(stderr, "\tid: %d\n", ntohs(iphdr->ip_id));

  if (ntohs(iphdr->ip_off) & IP_DF)
    fprintf(stderr, "\tfragment flag: DF\n");
  else if (ntohs(iphdr->ip_off) & IP_MF)
    fprintf(stderr, "\tfragment flag: MF\n");
  else if (ntohs(iphdr->ip_off) & IP_RF)
    fprintf(stderr, "\tfragment flag: R\n");

  fprintf(stderr, "\tfragment offset: %d\n", ntohs(iphdr->ip_off) & IP_OFFMASK);
  fprintf(stderr, "\tTTL: %d\n", iphdr->ip_ttl);
  fprintf(stderr, "\tprotocol: %d\n", iphdr->ip_p);

  /*Keep checksum in NBO*/
  fprintf(stderr, "\tchecksum: %d\n", iphdr->ip_sum);

  fprintf(stderr, "\tsource: ");
  print_addr_ip_int(ntohl(iphdr->ip_src));

  fprintf(stderr, "\tdestination: ");
  print_addr_ip_int(ntohl(iphdr->ip_dst));
}

void print_hdr_udp(uint8_t *buf) {
  struct sr_udp_hdr_t *udp_hdr = (struct sr_udp_hdr_t *) (buf);
  fprintf(stderr, "UDP header:\n");
  fprintf(stderr, "\tsource port: %d\n", ntohs(udp_hdr->src_port));
  fprintf(stderr, "\tdestination port: %d\n", ntohs(udp_hdr->src_port));
  fprintf(stderr, "\tdatagram length: %d\n", ntohs(udp_hdr->len));
  fprintf(stderr, "\tchecksum: %d\n", udp_hdr->cksum);
}

void print_rip(uint8_t *buf, int entries_len) {
  sr_rip_packet_t *rip_pkt = (sr_rip_packet_t *) (buf);
  fprintf(stderr, "RIP packet:\n");
  fprintf(stderr, "\tcommand: %d\n", rip_pkt->command);
  fprintf(stderr, "\tversion: %d\n", rip_pkt->version);
  fprintf(stderr, "\tzero: %d\n", rip_pkt->zero);

  int i;
  for (i = 0; i < entries_len; i++) {
    fprintf(stderr, "\tRIP entry %d:\n", i + 1);
    fprintf(stderr, "\t\tfamily identifier: %d\n", ntohs(rip_pkt->entries[i].family_identifier));
    fprintf(stderr, "\t\troute_tag: %d\n", ntohs(rip_pkt->entries[i].route_tag));
    fprintf(stderr, "\t\tip: \n");
    print_addr_ip_int(ntohl(rip_pkt->entries[i].ip));
    fprintf(stderr, "\t\tmask: \n");
    print_addr_ip_int(ntohl(rip_pkt->entries[i].mask));
    fprintf(stderr, "\t\tnext hop: \n");
    print_addr_ip_int(ntohl(rip_pkt->entries[i].next_hop));
    fprintf(stderr, "\t\tmetric: %d\n", ntohl(rip_pkt->entries[i].metric));
  }
  fprintf(stderr, "End RIP packet\n");
}

/* Prints out ICMP header fields */
void print_hdr_icmp(uint8_t *buf) {
  sr_icmp_hdr_t *icmp_hdr = (sr_icmp_hdr_t *)(buf);
  fprintf(stderr, "ICMP header:\n");
  fprintf(stderr, "\ttype: %d\n", icmp_hdr->icmp_type);
  fprintf(stderr, "\tcode: %d\n", icmp_hdr->icmp_code);
  /* Keep checksum in NBO */
  fprintf(stderr, "\tchecksum: %d\n", icmp_hdr->icmp_sum);
}


/* Prints out fields in ARP header */
void print_hdr_arp(uint8_t *buf) {
  sr_arp_hdr_t *arp_hdr = (sr_arp_hdr_t *)(buf);
  fprintf(stderr, "ARP header\n");
  fprintf(stderr, "\thardware type: %d\n", ntohs(arp_hdr->ar_hrd));
  fprintf(stderr, "\tprotocol type: %d\n", ntohs(arp_hdr->ar_pro));
  fprintf(stderr, "\thardware address length: %d\n", arp_hdr->ar_hln);
  fprintf(stderr, "\tprotocol address length: %d\n", arp_hdr->ar_pln);
  fprintf(stderr, "\topcode: %d\n", ntohs(arp_hdr->ar_op));

  fprintf(stderr, "\tsender hardware address: ");
  print_addr_eth(arp_hdr->ar_sha);
  fprintf(stderr, "\tsender ip address: ");
  print_addr_ip_int(ntohl(arp_hdr->ar_sip));

  fprintf(stderr, "\ttarget hardware address: ");
  print_addr_eth(arp_hdr->ar_tha);
  fprintf(stderr, "\ttarget ip address: ");
  print_addr_ip_int(ntohl(arp_hdr->ar_tip));
}

/* Prints out all possible headers, starting from Ethernet */
void print_hdrs(uint8_t *buf, uint32_t length) {

  /* Ethernet */
  int minlength = sizeof(sr_ethernet_hdr_t);
  if (length < minlength) {
    fprintf(stderr, "Failed to print ETHERNET header, insufficient length\n");
    return;
  }

  uint16_t ethtype = ethertype(buf);
  print_hdr_eth(buf);

  if (ethtype == ethertype_ip) { /* IP */
    minlength += sizeof(sr_ip_hdr_t);
    if (length < minlength) {
      fprintf(stderr, "Failed to print IP header, insufficient length\n");
      return;
    }

    print_hdr_ip(buf + sizeof(sr_ethernet_hdr_t));
    uint8_t ip_proto = ip_protocol(buf + sizeof(sr_ethernet_hdr_t));

    if (ip_proto == ip_protocol_icmp) { /* ICMP */
      minlength += sizeof(sr_icmp_hdr_t);
      if (length < minlength)
        fprintf(stderr, "Failed to print ICMP header, insufficient length\n");
      else
        print_hdr_icmp(buf + sizeof(sr_ethernet_hdr_t) + sizeof(sr_ip_hdr_t));
    }
  }
  else if (ethtype == ethertype_arp) { /* ARP */
    minlength += sizeof(sr_arp_hdr_t);
    if (length < minlength)
      fprintf(stderr, "Failed to print ARP header, insufficient length\n");
    else
      print_hdr_arp(buf + sizeof(sr_ethernet_hdr_t));
  }
  else {
    fprintf(stderr, "Unrecognized Ethernet Type: %d\n", ethtype);
  }
}

void print_routing_table(struct sr_instance *sr)
{
  printf("==========================================================================\n");
  printf("%-18s%-18s%-18s%-8sMetric\n", "Destination", "Gateway", "Subnet Mask", "Iface");
  printf("%-18s%-18s%-18s%-8s----\n", "-----------", "-------", "-----------", "-----");

  struct sr_rt* entry = sr->routing_table;
  if (entry == NULL)
  {
    printf("The forwarding table is empty!\n");
  }
  else
  {
    while(entry != NULL)
    {
      printf("%-18s",inet_ntoa(entry->dest));
      printf("%-18s",inet_ntoa(entry->gw));
      printf("%-18s",inet_ntoa(entry->mask));
      printf("%-8s",entry->interface);
      printf("%d\n", entry->metric);

      entry = entry->next;
    }
  }
  printf("==========================================================================\n");
} /* -- print_routing_table -- */

uint16_t udp_cksum(const struct sr_ip_hdr* ip_hdr, const struct sr_udp_hdr* udp_hdr, const uint8_t* payload) {
  uint16_t udp_len = ntohs(udp_hdr->length);

  struct sr_udp_pseudo_hdr pseudo;

  pseudo.src_ip   = ip_hdr->ip_src;
  pseudo.dst_ip   = ip_hdr->ip_dst;
  pseudo.zero     = 0;
  pseudo.protocol = ip_hdr->ip_p;
  pseudo.udp_len  = udp_hdr->length;

  size_t total_len = sizeof(pseudo) + udp_len;
  uint8_t* buf = malloc(total_len);
  if (!buf) return 0;

  memcpy(buf, &pseudo, sizeof(pseudo));
  memcpy(buf + sizeof(pseudo), udp_hdr, sizeof(struct sr_udp_hdr));
  memcpy(buf + sizeof(pseudo) + sizeof(struct sr_udp_hdr),
         payload,
         udp_len - sizeof(struct sr_udp_hdr));

  uint16_t result = cksum(buf, total_len);
  free(buf);
  return result;
}
