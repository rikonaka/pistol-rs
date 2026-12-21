#![cfg_attr(docsrs, feature(doc_cfg))]
#![doc = include_str!("lib.md")]
use chrono::Local;
use crossbeam_channel::Receiver;
use crossbeam_channel::Sender;
use crossbeam_channel::unbounded;
use dns_lookup::lookup_host;
use netring::BpfFilter;
use netring::Capture as NetringCapture;
use netring::Injector;
use pcapture::Capture;
use pnet::datalink;
use pnet::datalink::MacAddr;
use pnet::packet::ethernet::EtherType;
use pnet::packet::ethernet::EtherTypes;
use pnet::packet::ethernet::MutableEthernetPacket;
use pnet::packet::ip::IpNextHeaderProtocols;
use pnet::packet::ipv4::MutableIpv4Packet;
use pnet::packet::ipv6::MutableIpv6Packet;
use pnet::transport::TransportChannelType::Layer3;
use pnet::transport::TransportSender;
use pnet::transport::transport_channel;
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::collections::HashMap;
use std::collections::btree_map::IntoIter;
use std::collections::btree_map::Iter;
use std::collections::btree_map::IterMut;
use std::hash::Hash;
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;
use std::panic::Location;
use std::str::FromStr;
use std::sync::Arc;
use std::thread;
use std::time::Duration;
use std::time::Instant;
use subnetwork::Ipv4Pool;
use subnetwork::Ipv6Pool;
use tracing::Level;
use tracing::debug;
use tracing::error;
use tracing::warn;
use tracing_subscriber::FmtSubscriber;

mod error;
mod flood;
mod layer;
mod os;
mod ping;
mod route;
mod scan;
mod trace;
mod utils;
mod vs;

use crate::layer::ETHERNET_HEADER_SIZE;
use crate::layer::PNET_BUFF_SIZE;

use crate::error::PistolError;
use crate::flood::Floods;
use crate::layer::PacketFilter;
use crate::os::OsDetects;
use crate::os::dbparser::NmapOsDb;
use crate::ping::HostPings;
use crate::route::NetInfo;
use crate::route::infer_net_info;
use crate::route::infer_net_info_multi;
use crate::scan::MacScans;
use crate::scan::PortScans;
use crate::trace::Trace;
use crate::vs::PistolVsScans;

pub type Result<T, E = error::PistolError> = std::result::Result<T, E>;

pub const TOP_100_PORTS: [u16; 100] = [
    7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113, 119, 135, 139, 143,
    144, 179, 199, 389, 427, 443, 444, 445, 465, 513, 514, 515, 543, 544, 548, 554, 587, 631, 646,
    873, 990, 993, 995, 1025, 1026, 1027, 1028, 1029, 1110, 1433, 1720, 1723, 1755, 1900, 2000,
    2001, 2049, 2121, 2717, 3000, 3128, 3306, 3389, 3986, 4899, 5000, 5009, 5051, 5060, 5101, 5190,
    5357, 5432, 5631, 5666, 5800, 5900, 6000, 6001, 6646, 7070, 8000, 8008, 8009, 8080, 8081, 8443,
    8888, 9100, 9999, 10000, 32768, 49152, 49153, 49154, 49155, 49156, 49157,
];

pub const TOP_1000_PORTS: [u16; 1000] = [
    1, 3, 4, 6, 7, 9, 13, 17, 19, 20, 21, 22, 23, 24, 25, 26, 30, 32, 33, 37, 42, 43, 49, 53, 70,
    79, 80, 81, 82, 83, 84, 85, 88, 89, 90, 99, 100, 106, 109, 110, 111, 113, 119, 125, 135, 139,
    143, 144, 146, 161, 163, 179, 199, 211, 212, 222, 254, 255, 256, 259, 264, 280, 301, 306, 311,
    340, 366, 389, 406, 407, 416, 417, 425, 427, 443, 444, 445, 458, 464, 465, 481, 497, 500, 512,
    513, 514, 515, 524, 541, 543, 544, 545, 548, 554, 555, 563, 587, 593, 616, 617, 625, 631, 636,
    646, 648, 666, 667, 668, 683, 687, 691, 700, 705, 711, 714, 720, 722, 726, 749, 765, 777, 783,
    787, 800, 801, 808, 843, 873, 880, 888, 898, 900, 901, 902, 903, 911, 912, 981, 987, 990, 992,
    993, 995, 999, 1000, 1001, 1002, 1007, 1009, 1010, 1011, 1021, 1022, 1023, 1024, 1025, 1026,
    1027, 1028, 1029, 1030, 1031, 1032, 1033, 1034, 1035, 1036, 1037, 1038, 1039, 1040, 1041, 1042,
    1043, 1044, 1045, 1046, 1047, 1048, 1049, 1050, 1051, 1052, 1053, 1054, 1055, 1056, 1057, 1058,
    1059, 1060, 1061, 1062, 1063, 1064, 1065, 1066, 1067, 1068, 1069, 1070, 1071, 1072, 1073, 1074,
    1075, 1076, 1077, 1078, 1079, 1080, 1081, 1082, 1083, 1084, 1085, 1086, 1087, 1088, 1089, 1090,
    1091, 1092, 1093, 1094, 1095, 1096, 1097, 1098, 1099, 1100, 1102, 1104, 1105, 1106, 1107, 1108,
    1110, 1111, 1112, 1113, 1114, 1117, 1119, 1121, 1122, 1123, 1124, 1126, 1130, 1131, 1132, 1137,
    1138, 1141, 1145, 1147, 1148, 1149, 1151, 1152, 1154, 1163, 1164, 1165, 1166, 1169, 1174, 1175,
    1183, 1185, 1186, 1187, 1192, 1198, 1199, 1201, 1213, 1216, 1217, 1218, 1233, 1234, 1236, 1244,
    1247, 1248, 1259, 1271, 1272, 1277, 1287, 1296, 1300, 1301, 1309, 1310, 1311, 1322, 1328, 1334,
    1352, 1417, 1433, 1434, 1443, 1455, 1461, 1494, 1500, 1501, 1503, 1521, 1524, 1533, 1556, 1580,
    1583, 1594, 1600, 1641, 1658, 1666, 1687, 1688, 1700, 1717, 1718, 1719, 1720, 1721, 1723, 1755,
    1761, 1782, 1783, 1801, 1805, 1812, 1839, 1840, 1862, 1863, 1864, 1875, 1900, 1914, 1935, 1947,
    1971, 1972, 1974, 1984, 1998, 1999, 2000, 2001, 2002, 2003, 2004, 2005, 2006, 2007, 2008, 2009,
    2010, 2013, 2020, 2021, 2022, 2030, 2033, 2034, 2035, 2038, 2040, 2041, 2042, 2043, 2045, 2046,
    2047, 2048, 2049, 2065, 2068, 2099, 2100, 2103, 2105, 2106, 2107, 2111, 2119, 2121, 2126, 2135,
    2144, 2160, 2161, 2170, 2179, 2190, 2191, 2196, 2200, 2222, 2251, 2260, 2288, 2301, 2323, 2366,
    2381, 2382, 2383, 2393, 2394, 2399, 2401, 2492, 2500, 2522, 2525, 2557, 2601, 2602, 2604, 2605,
    2607, 2608, 2638, 2701, 2702, 2710, 2717, 2718, 2725, 2800, 2809, 2811, 2869, 2875, 2909, 2910,
    2920, 2967, 2968, 2998, 3000, 3001, 3003, 3005, 3006, 3007, 3011, 3013, 3017, 3030, 3031, 3052,
    3071, 3077, 3128, 3168, 3211, 3221, 3260, 3261, 3268, 3269, 3283, 3300, 3301, 3306, 3322, 3323,
    3324, 3325, 3333, 3351, 3367, 3369, 3370, 3371, 3372, 3389, 3390, 3404, 3476, 3493, 3517, 3527,
    3546, 3551, 3580, 3659, 3689, 3690, 3703, 3737, 3766, 3784, 3800, 3801, 3809, 3814, 3826, 3827,
    3828, 3851, 3869, 3871, 3878, 3880, 3889, 3905, 3914, 3918, 3920, 3945, 3971, 3986, 3995, 3998,
    4000, 4001, 4002, 4003, 4004, 4005, 4006, 4045, 4111, 4125, 4126, 4129, 4224, 4242, 4279, 4321,
    4343, 4443, 4444, 4445, 4446, 4449, 4550, 4567, 4662, 4848, 4899, 4900, 4998, 5000, 5001, 5002,
    5003, 5004, 5009, 5030, 5033, 5050, 5051, 5054, 5060, 5061, 5080, 5087, 5100, 5101, 5102, 5120,
    5190, 5200, 5214, 5221, 5222, 5225, 5226, 5269, 5280, 5298, 5357, 5405, 5414, 5431, 5432, 5440,
    5500, 5510, 5544, 5550, 5555, 5560, 5566, 5631, 5633, 5666, 5678, 5679, 5718, 5730, 5800, 5801,
    5802, 5810, 5811, 5815, 5822, 5825, 5850, 5859, 5862, 5877, 5900, 5901, 5902, 5903, 5904, 5906,
    5907, 5910, 5911, 5915, 5922, 5925, 5950, 5952, 5959, 5960, 5961, 5962, 5963, 5987, 5988, 5989,
    5998, 5999, 6000, 6001, 6002, 6003, 6004, 6005, 6006, 6007, 6009, 6025, 6059, 6100, 6101, 6106,
    6112, 6123, 6129, 6156, 6346, 6389, 6502, 6510, 6543, 6547, 6565, 6566, 6567, 6580, 6646, 6666,
    6667, 6668, 6669, 6689, 6692, 6699, 6779, 6788, 6789, 6792, 6839, 6881, 6901, 6969, 7000, 7001,
    7002, 7004, 7007, 7019, 7025, 7070, 7100, 7103, 7106, 7200, 7201, 7402, 7435, 7443, 7496, 7512,
    7625, 7627, 7676, 7741, 7777, 7778, 7800, 7911, 7920, 7921, 7937, 7938, 7999, 8000, 8001, 8002,
    8007, 8008, 8009, 8010, 8011, 8021, 8022, 8031, 8042, 8045, 8080, 8081, 8082, 8083, 8084, 8085,
    8086, 8087, 8088, 8089, 8090, 8093, 8099, 8100, 8180, 8181, 8192, 8193, 8194, 8200, 8222, 8254,
    8290, 8291, 8292, 8300, 8333, 8383, 8400, 8402, 8443, 8500, 8600, 8649, 8651, 8652, 8654, 8701,
    8800, 8873, 8888, 8899, 8994, 9000, 9001, 9002, 9003, 9009, 9010, 9011, 9040, 9050, 9071, 9080,
    9081, 9090, 9091, 9099, 9100, 9101, 9102, 9103, 9110, 9111, 9200, 9207, 9220, 9290, 9415, 9418,
    9485, 9500, 9502, 9503, 9535, 9575, 9593, 9594, 9595, 9618, 9666, 9876, 9877, 9878, 9898, 9900,
    9917, 9929, 9943, 9944, 9968, 9998, 9999, 10000, 10001, 10002, 10003, 10004, 10009, 10010,
    10012, 10024, 10025, 10082, 10180, 10215, 10243, 10566, 10616, 10617, 10621, 10626, 10628,
    10629, 10778, 11110, 11111, 11967, 12000, 12174, 12265, 12345, 13456, 13722, 13782, 13783,
    14000, 14238, 14441, 14442, 15000, 15002, 15003, 15004, 15660, 15742, 16000, 16001, 16012,
    16016, 16018, 16080, 16113, 16992, 16993, 17877, 17988, 18040, 18101, 18988, 19101, 19283,
    19315, 19350, 19780, 19801, 19842, 20000, 20005, 20031, 20221, 20222, 20828, 21571, 22939,
    23502, 24444, 24800, 25734, 25735, 26214, 27000, 27352, 27353, 27355, 27356, 27715, 28201,
    30000, 30718, 30951, 31038, 31337, 32768, 32769, 32770, 32771, 32772, 32773, 32774, 32775,
    32776, 32777, 32778, 32779, 32780, 32781, 32782, 32783, 32784, 32785, 33354, 33899, 34571,
    34572, 34573, 35500, 38292, 40193, 40911, 41511, 42510, 44176, 44442, 44443, 44501, 45100,
    48080, 49152, 49153, 49154, 49155, 49156, 49157, 49158, 49159, 49160, 49161, 49163, 49165,
    49167, 49175, 49176, 49400, 49999, 50000, 50001, 50002, 50003, 50006, 50300, 50389, 50500,
    50636, 50800, 51103, 51493, 52673, 52822, 52848, 52869, 54045, 54328, 55055, 55056, 55555,
    55600, 56737, 56738, 57294, 57797, 58080, 60020, 60443, 61532, 61900, 62078, 63331, 64623,
    64680, 65000, 65129, 65389,
];

pub const TOP_100_TCP_PORTS: [u16; 100] = [
    7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113, 119, 135, 139, 143,
    144, 179, 199, 389, 427, 443, 444, 445, 465, 513, 514, 515, 543, 544, 548, 554, 587, 631, 646,
    873, 990, 993, 995, 1025, 1026, 1027, 1028, 1029, 1110, 1433, 1720, 1723, 1755, 1900, 2000,
    2001, 2049, 2121, 2717, 3000, 3128, 3306, 3389, 3986, 4899, 5000, 5009, 5051, 5060, 5101, 5190,
    5357, 5432, 5631, 5666, 5800, 5900, 6000, 6001, 6646, 7070, 8000, 8008, 8009, 8080, 8081, 8443,
    8888, 9100, 9999, 10000, 32768, 49152, 49153, 49154, 49155, 49156, 49157,
];

pub const TOP_1000_TCP_PORTS: [u16; 1000] = [
    1, 3, 4, 6, 7, 9, 13, 17, 19, 20, 21, 22, 23, 24, 25, 26, 30, 32, 33, 37, 42, 43, 49, 53, 70,
    79, 80, 81, 82, 83, 84, 85, 88, 89, 90, 99, 100, 106, 109, 110, 111, 113, 119, 125, 135, 139,
    143, 144, 146, 161, 163, 179, 199, 211, 212, 222, 254, 255, 256, 259, 264, 280, 301, 306, 311,
    340, 366, 389, 406, 407, 416, 417, 425, 427, 443, 444, 445, 458, 464, 465, 481, 497, 500, 512,
    513, 514, 515, 524, 541, 543, 544, 545, 548, 554, 555, 563, 587, 593, 616, 617, 625, 631, 636,
    646, 648, 666, 667, 668, 683, 687, 691, 700, 705, 711, 714, 720, 722, 726, 749, 765, 777, 783,
    787, 800, 801, 808, 843, 873, 880, 888, 898, 900, 901, 902, 903, 911, 912, 981, 987, 990, 992,
    993, 995, 999, 1000, 1001, 1002, 1007, 1009, 1010, 1011, 1021, 1022, 1023, 1024, 1025, 1026,
    1027, 1028, 1029, 1030, 1031, 1032, 1033, 1034, 1035, 1036, 1037, 1038, 1039, 1040, 1041, 1042,
    1043, 1044, 1045, 1046, 1047, 1048, 1049, 1050, 1051, 1052, 1053, 1054, 1055, 1056, 1057, 1058,
    1059, 1060, 1061, 1062, 1063, 1064, 1065, 1066, 1067, 1068, 1069, 1070, 1071, 1072, 1073, 1074,
    1075, 1076, 1077, 1078, 1079, 1080, 1081, 1082, 1083, 1084, 1085, 1086, 1087, 1088, 1089, 1090,
    1091, 1092, 1093, 1094, 1095, 1096, 1097, 1098, 1099, 1100, 1102, 1104, 1105, 1106, 1107, 1108,
    1110, 1111, 1112, 1113, 1114, 1117, 1119, 1121, 1122, 1123, 1124, 1126, 1130, 1131, 1132, 1137,
    1138, 1141, 1145, 1147, 1148, 1149, 1151, 1152, 1154, 1163, 1164, 1165, 1166, 1169, 1174, 1175,
    1183, 1185, 1186, 1187, 1192, 1198, 1199, 1201, 1213, 1216, 1217, 1218, 1233, 1234, 1236, 1244,
    1247, 1248, 1259, 1271, 1272, 1277, 1287, 1296, 1300, 1301, 1309, 1310, 1311, 1322, 1328, 1334,
    1352, 1417, 1433, 1434, 1443, 1455, 1461, 1494, 1500, 1501, 1503, 1521, 1524, 1533, 1556, 1580,
    1583, 1594, 1600, 1641, 1658, 1666, 1687, 1688, 1700, 1717, 1718, 1719, 1720, 1721, 1723, 1755,
    1761, 1782, 1783, 1801, 1805, 1812, 1839, 1840, 1862, 1863, 1864, 1875, 1900, 1914, 1935, 1947,
    1971, 1972, 1974, 1984, 1998, 1999, 2000, 2001, 2002, 2003, 2004, 2005, 2006, 2007, 2008, 2009,
    2010, 2013, 2020, 2021, 2022, 2030, 2033, 2034, 2035, 2038, 2040, 2041, 2042, 2043, 2045, 2046,
    2047, 2048, 2049, 2065, 2068, 2099, 2100, 2103, 2105, 2106, 2107, 2111, 2119, 2121, 2126, 2135,
    2144, 2160, 2161, 2170, 2179, 2190, 2191, 2196, 2200, 2222, 2251, 2260, 2288, 2301, 2323, 2366,
    2381, 2382, 2383, 2393, 2394, 2399, 2401, 2492, 2500, 2522, 2525, 2557, 2601, 2602, 2604, 2605,
    2607, 2608, 2638, 2701, 2702, 2710, 2717, 2718, 2725, 2800, 2809, 2811, 2869, 2875, 2909, 2910,
    2920, 2967, 2968, 2998, 3000, 3001, 3003, 3005, 3006, 3007, 3011, 3013, 3017, 3030, 3031, 3052,
    3071, 3077, 3128, 3168, 3211, 3221, 3260, 3261, 3268, 3269, 3283, 3300, 3301, 3306, 3322, 3323,
    3324, 3325, 3333, 3351, 3367, 3369, 3370, 3371, 3372, 3389, 3390, 3404, 3476, 3493, 3517, 3527,
    3546, 3551, 3580, 3659, 3689, 3690, 3703, 3737, 3766, 3784, 3800, 3801, 3809, 3814, 3826, 3827,
    3828, 3851, 3869, 3871, 3878, 3880, 3889, 3905, 3914, 3918, 3920, 3945, 3971, 3986, 3995, 3998,
    4000, 4001, 4002, 4003, 4004, 4005, 4006, 4045, 4111, 4125, 4126, 4129, 4224, 4242, 4279, 4321,
    4343, 4443, 4444, 4445, 4446, 4449, 4550, 4567, 4662, 4848, 4899, 4900, 4998, 5000, 5001, 5002,
    5003, 5004, 5009, 5030, 5033, 5050, 5051, 5054, 5060, 5061, 5080, 5087, 5100, 5101, 5102, 5120,
    5190, 5200, 5214, 5221, 5222, 5225, 5226, 5269, 5280, 5298, 5357, 5405, 5414, 5431, 5432, 5440,
    5500, 5510, 5544, 5550, 5555, 5560, 5566, 5631, 5633, 5666, 5678, 5679, 5718, 5730, 5800, 5801,
    5802, 5810, 5811, 5815, 5822, 5825, 5850, 5859, 5862, 5877, 5900, 5901, 5902, 5903, 5904, 5906,
    5907, 5910, 5911, 5915, 5922, 5925, 5950, 5952, 5959, 5960, 5961, 5962, 5963, 5987, 5988, 5989,
    5998, 5999, 6000, 6001, 6002, 6003, 6004, 6005, 6006, 6007, 6009, 6025, 6059, 6100, 6101, 6106,
    6112, 6123, 6129, 6156, 6346, 6389, 6502, 6510, 6543, 6547, 6565, 6566, 6567, 6580, 6646, 6666,
    6667, 6668, 6669, 6689, 6692, 6699, 6779, 6788, 6789, 6792, 6839, 6881, 6901, 6969, 7000, 7001,
    7002, 7004, 7007, 7019, 7025, 7070, 7100, 7103, 7106, 7200, 7201, 7402, 7435, 7443, 7496, 7512,
    7625, 7627, 7676, 7741, 7777, 7778, 7800, 7911, 7920, 7921, 7937, 7938, 7999, 8000, 8001, 8002,
    8007, 8008, 8009, 8010, 8011, 8021, 8022, 8031, 8042, 8045, 8080, 8081, 8082, 8083, 8084, 8085,
    8086, 8087, 8088, 8089, 8090, 8093, 8099, 8100, 8180, 8181, 8192, 8193, 8194, 8200, 8222, 8254,
    8290, 8291, 8292, 8300, 8333, 8383, 8400, 8402, 8443, 8500, 8600, 8649, 8651, 8652, 8654, 8701,
    8800, 8873, 8888, 8899, 8994, 9000, 9001, 9002, 9003, 9009, 9010, 9011, 9040, 9050, 9071, 9080,
    9081, 9090, 9091, 9099, 9100, 9101, 9102, 9103, 9110, 9111, 9200, 9207, 9220, 9290, 9415, 9418,
    9485, 9500, 9502, 9503, 9535, 9575, 9593, 9594, 9595, 9618, 9666, 9876, 9877, 9878, 9898, 9900,
    9917, 9929, 9943, 9944, 9968, 9998, 9999, 10000, 10001, 10002, 10003, 10004, 10009, 10010,
    10012, 10024, 10025, 10082, 10180, 10215, 10243, 10566, 10616, 10617, 10621, 10626, 10628,
    10629, 10778, 11110, 11111, 11967, 12000, 12174, 12265, 12345, 13456, 13722, 13782, 13783,
    14000, 14238, 14441, 14442, 15000, 15002, 15003, 15004, 15660, 15742, 16000, 16001, 16012,
    16016, 16018, 16080, 16113, 16992, 16993, 17877, 17988, 18040, 18101, 18988, 19101, 19283,
    19315, 19350, 19780, 19801, 19842, 20000, 20005, 20031, 20221, 20222, 20828, 21571, 22939,
    23502, 24444, 24800, 25734, 25735, 26214, 27000, 27352, 27353, 27355, 27356, 27715, 28201,
    30000, 30718, 30951, 31038, 31337, 32768, 32769, 32770, 32771, 32772, 32773, 32774, 32775,
    32776, 32777, 32778, 32779, 32780, 32781, 32782, 32783, 32784, 32785, 33354, 33899, 34571,
    34572, 34573, 35500, 38292, 40193, 40911, 41511, 42510, 44176, 44442, 44443, 44501, 45100,
    48080, 49152, 49153, 49154, 49155, 49156, 49157, 49158, 49159, 49160, 49161, 49163, 49165,
    49167, 49175, 49176, 49400, 49999, 50000, 50001, 50002, 50003, 50006, 50300, 50389, 50500,
    50636, 50800, 51103, 51493, 52673, 52822, 52848, 52869, 54045, 54328, 55055, 55056, 55555,
    55600, 56737, 56738, 57294, 57797, 58080, 60020, 60443, 61532, 61900, 62078, 63331, 64623,
    64680, 65000, 65129, 65389,
];

pub const TOP_100_UDP_PORTS: [u16; 100] = [
    7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113, 119, 135, 139, 143,
    144, 179, 199, 389, 427, 443, 444, 445, 465, 513, 514, 515, 543, 544, 548, 554, 587, 631, 646,
    873, 990, 993, 995, 1025, 1026, 1027, 1028, 1029, 1110, 1433, 1720, 1723, 1755, 1900, 2000,
    2001, 2049, 2121, 2717, 3000, 3128, 3306, 3389, 3986, 4899, 5000, 5009, 5051, 5060, 5101, 5190,
    5357, 5432, 5631, 5666, 5800, 5900, 6000, 6001, 6646, 7070, 8000, 8008, 8009, 8080, 8081, 8443,
    8888, 9100, 9999, 10000, 32768, 49152, 49153, 49154, 49155, 49156, 49157,
];

pub const TOP_1000_UDP_PORTS: [u16; 1000] = [
    1, 3, 4, 6, 7, 9, 13, 17, 19, 20, 21, 22, 23, 24, 25, 26, 30, 32, 33, 37, 42, 43, 49, 53, 70,
    79, 80, 81, 82, 83, 84, 85, 88, 89, 90, 99, 100, 106, 109, 110, 111, 113, 119, 125, 135, 139,
    143, 144, 146, 161, 163, 179, 199, 211, 212, 222, 254, 255, 256, 259, 264, 280, 301, 306, 311,
    340, 366, 389, 406, 407, 416, 417, 425, 427, 443, 444, 445, 458, 464, 465, 481, 497, 500, 512,
    513, 514, 515, 524, 541, 543, 544, 545, 548, 554, 555, 563, 587, 593, 616, 617, 625, 631, 636,
    646, 648, 666, 667, 668, 683, 687, 691, 700, 705, 711, 714, 720, 722, 726, 749, 765, 777, 783,
    787, 800, 801, 808, 843, 873, 880, 888, 898, 900, 901, 902, 903, 911, 912, 981, 987, 990, 992,
    993, 995, 999, 1000, 1001, 1002, 1007, 1009, 1010, 1011, 1021, 1022, 1023, 1024, 1025, 1026,
    1027, 1028, 1029, 1030, 1031, 1032, 1033, 1034, 1035, 1036, 1037, 1038, 1039, 1040, 1041, 1042,
    1043, 1044, 1045, 1046, 1047, 1048, 1049, 1050, 1051, 1052, 1053, 1054, 1055, 1056, 1057, 1058,
    1059, 1060, 1061, 1062, 1063, 1064, 1065, 1066, 1067, 1068, 1069, 1070, 1071, 1072, 1073, 1074,
    1075, 1076, 1077, 1078, 1079, 1080, 1081, 1082, 1083, 1084, 1085, 1086, 1087, 1088, 1089, 1090,
    1091, 1092, 1093, 1094, 1095, 1096, 1097, 1098, 1099, 1100, 1102, 1104, 1105, 1106, 1107, 1108,
    1110, 1111, 1112, 1113, 1114, 1117, 1119, 1121, 1122, 1123, 1124, 1126, 1130, 1131, 1132, 1137,
    1138, 1141, 1145, 1147, 1148, 1149, 1151, 1152, 1154, 1163, 1164, 1165, 1166, 1169, 1174, 1175,
    1183, 1185, 1186, 1187, 1192, 1198, 1199, 1201, 1213, 1216, 1217, 1218, 1233, 1234, 1236, 1244,
    1247, 1248, 1259, 1271, 1272, 1277, 1287, 1296, 1300, 1301, 1309, 1310, 1311, 1322, 1328, 1334,
    1352, 1417, 1433, 1434, 1443, 1455, 1461, 1494, 1500, 1501, 1503, 1521, 1524, 1533, 1556, 1580,
    1583, 1594, 1600, 1641, 1658, 1666, 1687, 1688, 1700, 1717, 1718, 1719, 1720, 1721, 1723, 1755,
    1761, 1782, 1783, 1801, 1805, 1812, 1839, 1840, 1862, 1863, 1864, 1875, 1900, 1914, 1935, 1947,
    1971, 1972, 1974, 1984, 1998, 1999, 2000, 2001, 2002, 2003, 2004, 2005, 2006, 2007, 2008, 2009,
    2010, 2013, 2020, 2021, 2022, 2030, 2033, 2034, 2035, 2038, 2040, 2041, 2042, 2043, 2045, 2046,
    2047, 2048, 2049, 2065, 2068, 2099, 2100, 2103, 2105, 2106, 2107, 2111, 2119, 2121, 2126, 2135,
    2144, 2160, 2161, 2170, 2179, 2190, 2191, 2196, 2200, 2222, 2251, 2260, 2288, 2301, 2323, 2366,
    2381, 2382, 2383, 2393, 2394, 2399, 2401, 2492, 2500, 2522, 2525, 2557, 2601, 2602, 2604, 2605,
    2607, 2608, 2638, 2701, 2702, 2710, 2717, 2718, 2725, 2800, 2809, 2811, 2869, 2875, 2909, 2910,
    2920, 2967, 2968, 2998, 3000, 3001, 3003, 3005, 3006, 3007, 3011, 3013, 3017, 3030, 3031, 3052,
    3071, 3077, 3128, 3168, 3211, 3221, 3260, 3261, 3268, 3269, 3283, 3300, 3301, 3306, 3322, 3323,
    3324, 3325, 3333, 3351, 3367, 3369, 3370, 3371, 3372, 3389, 3390, 3404, 3476, 3493, 3517, 3527,
    3546, 3551, 3580, 3659, 3689, 3690, 3703, 3737, 3766, 3784, 3800, 3801, 3809, 3814, 3826, 3827,
    3828, 3851, 3869, 3871, 3878, 3880, 3889, 3905, 3914, 3918, 3920, 3945, 3971, 3986, 3995, 3998,
    4000, 4001, 4002, 4003, 4004, 4005, 4006, 4045, 4111, 4125, 4126, 4129, 4224, 4242, 4279, 4321,
    4343, 4443, 4444, 4445, 4446, 4449, 4550, 4567, 4662, 4848, 4899, 4900, 4998, 5000, 5001, 5002,
    5003, 5004, 5009, 5030, 5033, 5050, 5051, 5054, 5060, 5061, 5080, 5087, 5100, 5101, 5102, 5120,
    5190, 5200, 5214, 5221, 5222, 5225, 5226, 5269, 5280, 5298, 5357, 5405, 5414, 5431, 5432, 5440,
    5500, 5510, 5544, 5550, 5555, 5560, 5566, 5631, 5633, 5666, 5678, 5679, 5718, 5730, 5800, 5801,
    5802, 5810, 5811, 5815, 5822, 5825, 5850, 5859, 5862, 5877, 5900, 5901, 5902, 5903, 5904, 5906,
    5907, 5910, 5911, 5915, 5922, 5925, 5950, 5952, 5959, 5960, 5961, 5962, 5963, 5987, 5988, 5989,
    5998, 5999, 6000, 6001, 6002, 6003, 6004, 6005, 6006, 6007, 6009, 6025, 6059, 6100, 6101, 6106,
    6112, 6123, 6129, 6156, 6346, 6389, 6502, 6510, 6543, 6547, 6565, 6566, 6567, 6580, 6646, 6666,
    6667, 6668, 6669, 6689, 6692, 6699, 6779, 6788, 6789, 6792, 6839, 6881, 6901, 6969, 7000, 7001,
    7002, 7004, 7007, 7019, 7025, 7070, 7100, 7103, 7106, 7200, 7201, 7402, 7435, 7443, 7496, 7512,
    7625, 7627, 7676, 7741, 7777, 7778, 7800, 7911, 7920, 7921, 7937, 7938, 7999, 8000, 8001, 8002,
    8007, 8008, 8009, 8010, 8011, 8021, 8022, 8031, 8042, 8045, 8080, 8081, 8082, 8083, 8084, 8085,
    8086, 8087, 8088, 8089, 8090, 8093, 8099, 8100, 8180, 8181, 8192, 8193, 8194, 8200, 8222, 8254,
    8290, 8291, 8292, 8300, 8333, 8383, 8400, 8402, 8443, 8500, 8600, 8649, 8651, 8652, 8654, 8701,
    8800, 8873, 8888, 8899, 8994, 9000, 9001, 9002, 9003, 9009, 9010, 9011, 9040, 9050, 9071, 9080,
    9081, 9090, 9091, 9099, 9100, 9101, 9102, 9103, 9110, 9111, 9200, 9207, 9220, 9290, 9415, 9418,
    9485, 9500, 9502, 9503, 9535, 9575, 9593, 9594, 9595, 9618, 9666, 9876, 9877, 9878, 9898, 9900,
    9917, 9929, 9943, 9944, 9968, 9998, 9999, 10000, 10001, 10002, 10003, 10004, 10009, 10010,
    10012, 10024, 10025, 10082, 10180, 10215, 10243, 10566, 10616, 10617, 10621, 10626, 10628,
    10629, 10778, 11110, 11111, 11967, 12000, 12174, 12265, 12345, 13456, 13722, 13782, 13783,
    14000, 14238, 14441, 14442, 15000, 15002, 15003, 15004, 15660, 15742, 16000, 16001, 16012,
    16016, 16018, 16080, 16113, 16992, 16993, 17877, 17988, 18040, 18101, 18988, 19101, 19283,
    19315, 19350, 19780, 19801, 19842, 20000, 20005, 20031, 20221, 20222, 20828, 21571, 22939,
    23502, 24444, 24800, 25734, 25735, 26214, 27000, 27352, 27353, 27355, 27356, 27715, 28201,
    30000, 30718, 30951, 31038, 31337, 32768, 32769, 32770, 32771, 32772, 32773, 32774, 32775,
    32776, 32777, 32778, 32779, 32780, 32781, 32782, 32783, 32784, 32785, 33354, 33899, 34571,
    34572, 34573, 35500, 38292, 40193, 40911, 41511, 42510, 44176, 44442, 44443, 44501, 45100,
    48080, 49152, 49153, 49154, 49155, 49156, 49157, 49158, 49159, 49160, 49161, 49163, 49165,
    49167, 49175, 49176, 49400, 49999, 50000, 50001, 50002, 50003, 50006, 50300, 50389, 50500,
    50636, 50800, 51103, 51493, 52673, 52822, 52848, 52869, 54045, 54328, 55055, 55056, 55555,
    55600, 56737, 56738, 57294, 57797, 58080, 60020, 60443, 61532, 61900, 62078, 63331, 64623,
    64680, 65000, 65129, 65389,
];

/// The faster the sending speed,
/// the larger possiblity of network congestion and packet loss.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SendRate {
    /// Not very stable, but the fastest sending speed, which may cause network congestion and packet loss.
    VeryFast,
    /// The blance between sending speed and network congestion, which is the default sending speed.
    Fast,
    /// Very stable sending speed,
    /// which may cause less network congestion and packet loss,
    /// but may take more time to send the packets.
    Medium,
    /// Very slow sending speed,
    /// which is the most stable and causes the least network congestion and packet loss,
    /// but takes the longest time to send the packets.
    Slow,
    /// Custom sending speed,
    /// the first value is the sending window size,
    /// which is the maximum number of packets that can be sent at once,
    /// and the second value is the increment of the sending window size when the receiving rate is high,
    /// which is the number of packets to increase the window size by when the receiving rate is above the threshold.
    Custom(usize, usize),
}

impl SendRate {
    fn default_value(&self) -> (usize, usize) {
        match self {
            SendRate::VeryFast => (20000, 500),
            SendRate::Fast => (10000, 500),
            SendRate::Medium => (5000, 250),
            SendRate::Slow => (1000, 250),
            SendRate::Custom(ws, wsi) => (*ws, *wsi),
        }
    }
}

/// Avoid sending too many packets at once, which may cause network congestion and packet loss.
const SEND_WINDOW_THRESHOLD_RATE: f64 = 0.98;

struct SendWindow {
    /// The current sending window size, which is the maximum number of packets that can be sent at once.
    window_size: usize,
    /// The increment of the sending window size when the receiving rate is high, which is the number of packets to increase the window size by when the receiving rate is above the threshold.
    window_size_increment: usize,
    /// The number of packets that have been sent in the current window.
    current_send: usize,
    /// The number of packets that have been sent in the last window, which is used to calculate the receiving rate.
    last_send: usize,
    /// Store the history of the sending window size for debugging and analysis purposes.
    window_size_history: Vec<usize>,
    /// Whether the sending window is limited by the receiving rate.
    reach_bandwidth_limited: bool,
}

impl SendWindow {
    fn new(speed: SendRate) -> Self {
        let (window_size, window_size_increment) = speed.default_value();
        Self {
            window_size,
            window_size_increment,
            current_send: 0,
            last_send: 0,
            window_size_history: Vec::new(),
            reach_bandwidth_limited: false,
        }
    }
    /// Check whether the send window is full.
    /// If it is, stop sending packets.
    fn is_full(&mut self) -> bool {
        if self.current_send >= self.window_size {
            debug!(
                "send window is full: current={}, window={}",
                self.current_send, self.window_size
            );
            self.last_send = self.current_send;
            self.current_send = 0;
            true
        } else {
            self.current_send += 1;
            false
        }
    }
    /// Update the sending window size based on the number of packets sent and received.
    fn update(&mut self, recved: usize) {
        let recved_rate = if self.last_send > 0 {
            recved as f64 / self.last_send as f64
        } else {
            0.0
        };

        if recved_rate > SEND_WINDOW_THRESHOLD_RATE && !self.reach_bandwidth_limited {
            self.window_size_history.push(self.window_size);
            self.window_size += self.window_size_increment;
        } else {
            if self.window_size_history.len() > 0 {
                self.window_size = self.window_size_history[self.window_size_history.len() - 1];
            }

            self.reach_bandwidth_limited = true;
        }

        debug!(
            "now window: {}, current send: {}, recved: {}, received rate: {:.2}%, reach bandwidth limited: {}",
            self.window_size,
            self.current_send,
            recved,
            recved_rate * 100.0,
            self.reach_bandwidth_limited
        );
    }
}

#[derive(Debug, Clone, PartialEq, PartialOrd, Eq, Hash)]
pub enum LoopKey {
    Ip(IpAddr),
    Port(u16),
    IpPort(IpAddr, u16),
}

impl Ord for LoopKey {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (LoopKey::Ip(a), LoopKey::Ip(b)) => a.cmp(b),
            (LoopKey::Port(a), LoopKey::Port(b)) => a.cmp(b),
            (LoopKey::IpPort(a1, p1), LoopKey::IpPort(a2, p2)) => (a1, p1).cmp(&(a2, p2)),

            // the order of the three types is: Ip < Port < IpPort
            (LoopKey::Ip(_), LoopKey::Port(_)) => Ordering::Less,
            (LoopKey::Ip(_), LoopKey::IpPort(_, _)) => Ordering::Less,
            (LoopKey::Port(_), LoopKey::Ip(_)) => Ordering::Greater,
            (LoopKey::Port(_), LoopKey::IpPort(_, _)) => Ordering::Less,
            (LoopKey::IpPort(_, _), LoopKey::Ip(_)) => Ordering::Greater,
            (LoopKey::IpPort(_, _), LoopKey::Port(_)) => Ordering::Greater,
        }
    }
}

#[derive(Debug, Clone)]
struct LoopStates<V> {
    /// The key of the HashMap is the {IP}_{PORT}.
    data: BTreeMap<LoopKey, V>,
}

impl<V> Default for LoopStates<V> {
    fn default() -> Self {
        let data: BTreeMap<LoopKey, V> = BTreeMap::new();
        Self { data }
    }
}

impl<'a, V> IntoIterator for &'a LoopStates<V> {
    type Item = (&'a LoopKey, &'a V);
    type IntoIter = Iter<'a, LoopKey, V>;

    fn into_iter(self) -> Self::IntoIter {
        self.data.iter()
    }
}

impl<'a, V> IntoIterator for &'a mut LoopStates<V> {
    type Item = (&'a LoopKey, &'a mut V);
    type IntoIter = IterMut<'a, LoopKey, V>;

    fn into_iter(self) -> Self::IntoIter {
        self.data.iter_mut()
    }
}

impl<V> IntoIterator for LoopStates<V> {
    type Item = (LoopKey, V);
    type IntoIter = IntoIter<LoopKey, V>;

    fn into_iter(self) -> Self::IntoIter {
        self.data.into_iter()
    }
}

impl<V> LoopStates<V> {
    fn get_ip_port_mut(&mut self, ip: IpAddr, port: u16) -> Option<&mut V> {
        let key = LoopKey::IpPort(ip, port);
        self.data.get_mut(&key)
    }
    fn get_ip_mut(&mut self, ip: IpAddr) -> Option<&mut V> {
        let key = LoopKey::Ip(ip);
        self.data.get_mut(&key)
    }
    fn get_port_mut(&mut self, port: u16) -> Option<&mut V> {
        let key = LoopKey::Port(port);
        self.data.get_mut(&key)
    }
    fn insert_ip_port(&mut self, ip: IpAddr, port: u16, value: V) {
        let key = LoopKey::IpPort(ip, port);
        self.data.insert(key, value);
    }
    fn insert_ip(&mut self, ip: IpAddr, value: V) {
        let key = LoopKey::Ip(ip);
        self.data.insert(key, value);
    }
    fn insert_port(&mut self, port: u16, value: V) {
        let key = LoopKey::Port(port);
        self.data.insert(key, value);
    }
    fn len(&self) -> usize {
        self.data.len()
    }
}

#[allow(dead_code)]
fn get_ts() -> String {
    let now = Local::now();
    let ts = now.format("%H:%M:%S%.6f");
    ts.to_string()
}

struct L2Sender {
    sender: Box<dyn datalink::DataLinkSender>,
}

struct L3Sender {
    sender_ipv4: TransportSender,
    sender_ipv6: TransportSender,
    is_loopback: bool,
}

#[derive(Debug, Clone)]
struct SendPacketParam {
    dst_mac: MacAddr,
    src_mac: MacAddr,
    eth_type: EtherType,
    l3_payload: Arc<[u8]>,
    if_name: String,
    retransmit: usize,
}

struct PistolStream {
    l2_senders_fast: HashMap<String, Injector>,
    l2_senders: HashMap<String, L2Sender>,
    l3_senders: HashMap<String, L3Sender>,
    l2_receiver: Option<Receiver<Vec<Arc<[u8]>>>>,
    l2_receiver_ready: bool,
    l2_receiver_ready_sleep: bool,
    l2_receiver_count: u64,
    send_interval: u64, // ns
}

impl PistolStream {
    fn new() -> Self {
        Self {
            l2_senders_fast: HashMap::new(),
            l2_senders: HashMap::new(),
            l3_senders: HashMap::new(),
            l2_receiver: None,
            l2_receiver_ready: false,
            l2_receiver_ready_sleep: false,
            l2_receiver_count: 0,
            send_interval: 800000,
        }
    }
    // Netring version.
    fn init_sender_layer2_fast(&mut self) -> Result<(), PistolError> {
        for interface in datalink::interfaces() {
            debug!("init l2 fast sender for interface: {}", interface.name);
            let if_name = interface.name;
            let inj = Injector::builder()
                .interface(&if_name)
                .tx_timestamps(true)
                .qdisc_bypass(true)
                .build()?;

            self.l2_senders_fast.insert(if_name, inj);
        }
        Ok(())
    }
    fn init_sender_layer2(&mut self) -> Result<(), PistolError> {
        for interface in datalink::interfaces() {
            debug!("init l2 sender for interface: {}", interface.name);
            // layer2 channel
            let config = datalink::Config {
                write_buffer_size: PNET_BUFF_SIZE,
                read_buffer_size: PNET_BUFF_SIZE,
                read_timeout: None,
                write_timeout: None,
                channel_type: datalink::ChannelType::Layer2,
                bpf_fd_attempts: 1000,
                linux_fanout: None,
                promiscuous: false,
                socket_fd: None,
            };

            let (sender, _receiver) = match datalink::channel(&interface, config) {
                Ok(datalink::Channel::Ethernet(tx, rx)) => (tx, rx),
                Ok(_) => return Err(PistolError::CreateDatalinkChannelFailed),
                Err(e) => return Err(e.into()),
            };

            let l2_sender = L2Sender { sender };
            self.l2_senders.insert(interface.name.clone(), l2_sender);
        }

        Ok(())
    }
    fn init_sender_layer3(&mut self) -> Result<(), PistolError> {
        for interface in datalink::interfaces() {
            debug!("init l3 sender for interface: {}", interface.name);

            // layer3 channel
            let (loopback_sender_ipv4, _receiver) =
                transport_channel(PNET_BUFF_SIZE, Layer3(IpNextHeaderProtocols::Ipv4))?;
            let (loopback_sender_ipv6, _receiver) =
                transport_channel(PNET_BUFF_SIZE, Layer3(IpNextHeaderProtocols::Ipv6))?;

            let loopback = if interface.ips.iter().any(|ipn| ipn.ip().is_loopback()) {
                debug!("interface {} is loopback", interface.name);
                true
            } else {
                false
            };

            let l3_sender = L3Sender {
                sender_ipv4: loopback_sender_ipv4,
                sender_ipv6: loopback_sender_ipv6,
                is_loopback: loopback,
            };
            self.l3_senders.insert(interface.name.clone(), l3_sender);
        }
        Ok(())
    }
    /// Netring version.
    fn run_receiver_fast(
        sender: Sender<Vec<Arc<[u8]>>>,
        filter: Option<BpfFilter>,
        if_name: &str,
    ) -> Result<u64, PistolError> {
        let (s, r) = unbounded::<()>();
        let mut interface_count = 0;

        let listen_ifs = if if_name == "all" {
            let mut v = Vec::new();
            for i in datalink::interfaces() {
                v.push(i.name)
            }
            v
        } else {
            vec![if_name.to_string()]
        };

        for iname in listen_ifs {
            interface_count += 1;
            let sender = sender.clone();
            let filter = filter.clone();
            let s = s.clone();
            let if_name = if_name.to_string();
            thread::spawn(move || {
                debug!("start fast receiver for if_name: {}", iname);
                let mut cap = match NetringCapture::builder().interface(&if_name).build() {
                    Ok(cap) => cap,
                    Err(e) => {
                        error!("create capture for {} error: {}", iname, e);
                        return;
                    }
                };
                if let Some(filter) = &filter {
                    if let Err(e) = cap.set_filter(filter) {
                        eprintln!("netring set filter failed: {e}");
                    }
                }

                // Send a signal to indicate the receiver is ready to receive packets,
                // so that the sender can start sending packets without worrying about packet loss.
                if let Err(e) = s.send(()) {
                    error!("send ready signal error: {}", e);
                }

                let blocking_timeout = Duration::MAX;
                loop {
                    let mut pa: Vec<Arc<[u8]>> = Vec::new();
                    match cap.next_batch_blocking(blocking_timeout) {
                        Ok(pb) => {
                            if let Some(batch) = pb {
                                for pkt in &batch {
                                    let d = pkt.data();
                                    pa.push(Arc::from(d));
                                }
                            }
                        }
                        Err(e) => error!("next batch blocking failed: {e}"),
                    }

                    if pa.len() > 0 {
                        if let Err(e) = sender.send(pa) {
                            // timeout will drop sender
                            error!("send packet to {} error: {}", iname, e);
                        }
                    }
                }
            });
        }

        let mut all_ready = true;
        for _ in 0..interface_count {
            if let Err(e) = r.recv() {
                all_ready = false;
                error!("receive ready signal error: {}", e);
            }
        }

        if all_ready {
            Ok(interface_count)
        } else {
            panic!("some receivers failed to start");
        }
    }
    fn run_receiver(
        sender: Sender<Vec<Arc<[u8]>>>,
        filter: Option<String>,
        if_name: &str,
    ) -> Result<u64, PistolError> {
        let (s, r) = unbounded::<()>();
        let mut interface_count = 0;

        // Only listen on the necessary interfaces.
        let listen_ifs = if if_name == "all" {
            let mut v = Vec::new();
            for i in datalink::interfaces() {
                v.push(i.name)
            }
            v
        } else {
            vec![if_name.to_string()]
        };

        for iname in listen_ifs {
            interface_count += 1;
            let sender = sender.clone();
            let filter = filter.clone();
            let s = s.clone();
            thread::spawn(move || {
                debug!("start receiver for if_name: {}", iname);
                let mut cap = match Capture::new(&iname) {
                    Ok(cap) => cap,
                    Err(e) => {
                        error!("create capture for {} error: {}", iname, e);
                        return;
                    }
                };
                // cap.set_buffer_size(8 * 1024 * 1024);
                cap.set_buffer_size(1024);
                cap.set_timeout(10);
                // cap.set_promiscuous_mode(true);
                // cap.set_immediate_mode(true);
                if let Some(filter) = &filter {
                    cap.set_filter(filter);
                }

                let mut receiver_is_ready = false;

                loop {
                    if !receiver_is_ready {
                        // Send a signal to indicate the receiver is ready to receive packets,
                        // so that the sender can start sending packets without worrying about packet loss.
                        if let Err(e) = s.send(()) {
                            error!("send ready signal error: {}", e);
                        } else {
                            receiver_is_ready = true;
                        }
                    }

                    match cap.fetch_as_vec() {
                        Ok(packets) => {
                            let mut pa = Vec::new();
                            for p in packets {
                                pa.push(Arc::from(p));
                            }

                            if pa.len() > 0 {
                                if let Err(e) = sender.send(pa) {
                                    // timeout will drop sender
                                    error!("send packet to {} error: {}", iname, e);
                                }
                            }
                        }
                        Err(e) => error!("fetch packets from pcapture error: {e}"),
                    }
                }
            });
        }

        let mut all_ready = true;
        for _ in 0..interface_count {
            if let Err(e) = r.recv() {
                all_ready = false;
                error!("receive ready signal error: {}", e);
            }
        }

        if all_ready {
            Ok(interface_count)
        } else {
            panic!("some receivers failed to start");
        }
    }
    /// Initialize the PistolStream,
    /// which includes initializing the layer2 sender,
    /// layer3 sender and receiver.
    /// Normal sender, normal receiver.
    fn init(
        &mut self,
        filter: Option<String>,
        if_name: &str,
        send_interval: u64,
    ) -> Result<(), PistolError> {
        self.init_sender_layer2()?;
        self.init_sender_layer3()?;

        self.send_interval = send_interval;

        let (sender, receiver) = unbounded::<Vec<Arc<[u8]>>>();
        self.l2_receiver = Some(receiver);

        match Self::run_receiver(sender, filter, if_name) {
            Ok(count) => {
                self.l2_receiver_count = count;
                self.l2_receiver_ready = true;
                debug!("{count} receiver(s) is ready");
            }
            Err(e) => error!("init receiver error: {}", e),
        }

        Ok(())
    }
    /// Fast sender, fast receiver.
    fn init_fast(&mut self, filter: Option<BpfFilter>, if_name: &str) -> Result<(), PistolError> {
        self.init_sender_layer3()?;
        // for test
        self.init_sender_layer2_fast()?;

        let (sender, receiver) = unbounded::<Vec<Arc<[u8]>>>();
        self.l2_receiver = Some(receiver);

        match Self::run_receiver_fast(sender, filter, if_name) {
            Ok(count) => {
                self.l2_receiver_count = count;
                self.l2_receiver_ready = true;
                debug!("{count} receiver(s) is ready");
            }
            Err(e) => error!("init receiver error: {}", e),
        }

        Ok(())
    }
    /// Fast sender, normal receiver.
    fn init_half(&mut self, filter: Option<String>, if_name: &str) -> Result<(), PistolError> {
        self.init_sender_layer3()?;
        self.init_sender_layer2_fast()?;

        let (sender, receiver) = unbounded::<Vec<Arc<[u8]>>>();
        self.l2_receiver = Some(receiver);

        match Self::run_receiver(sender, filter, if_name) {
            Ok(count) => {
                self.l2_receiver_count = count;
                self.l2_receiver_ready = true;
                debug!("{count} receiver(s) is ready");
            }
            Err(e) => error!("init receiver error: {}", e),
        }

        Ok(())
    }
    /// For some scenarios (flood attack), user may only want to send packets without receiving packets,
    fn init_without_receiver(&mut self, send_interval: u64) -> Result<(), PistolError> {
        self.init_sender_layer2()?;
        self.init_sender_layer3()?;

        self.send_interval = send_interval;

        Ok(())
    }
    fn recv_packet(&mut self, timeout: Duration) -> Result<Vec<Arc<[u8]>>, PistolError> {
        let mut matched_packets = Vec::new();
        if let Some(receiver) = &self.l2_receiver {
            let start = Instant::now();
            loop {
                if start.elapsed() >= timeout {
                    break;
                }
                loop {
                    if !receiver.is_empty() {
                        match receiver.recv() {
                            Ok(packet) => {
                                matched_packets.extend_from_slice(&packet);
                            }
                            Err(_e) => break,
                        }
                    } else {
                        break;
                    }
                }
            }
        }
        Ok(matched_packets)
    }
    fn send_packet_fast(&mut self, input: SendPacketParam) -> Result<(), PistolError> {
        loop {
            // Avoid sending packets before the receiver is ready,
            // otherwise the sent packets may be lost and can not be received by the receiver.
            if self.l2_receiver_ready {
                // Sleep a while in first time to make sure the receiver is ready to receive packets,
                // since there may be some delay between the receiver is ready and the sender can start sending packets.
                if !self.l2_receiver_ready_sleep {
                    // Sleep 50 millis for every receivers.
                    let mut sleep_millis = self.l2_receiver_count * 100;
                    if sleep_millis > 500 {
                        // If there are too many receivers,
                        // we just sleep 500 millis to avoid sleeping too long.
                        sleep_millis = 500;
                    }

                    thread::sleep(Duration::from_millis(sleep_millis));
                    self.l2_receiver_ready_sleep = true;
                }
                break;
            }
        }

        let l3_payload = input.l3_payload;
        let dst_mac = input.dst_mac;
        let src_mac = input.src_mac;
        let eth_type = input.eth_type;
        let if_name = input.if_name;
        let retransmit = input.retransmit;

        let payload_len = l3_payload.len();
        let ethernet_buff_len = ETHERNET_HEADER_SIZE + payload_len;
        let mut buff = vec![0u8; ethernet_buff_len];
        let mut ethernet_packet = match MutableEthernetPacket::new(&mut buff) {
            Some(p) => p,
            None => {
                return Err(PistolError::BuildPacketError {
                    location: Location::caller().to_string(),
                });
            }
        };
        ethernet_packet.set_destination(dst_mac);
        ethernet_packet.set_source(src_mac);
        ethernet_packet.set_ethertype(eth_type);
        ethernet_packet.set_payload(&l3_payload);

        if dst_mac == src_mac {
            // loopback address
            match self.l3_senders.get_mut(&if_name) {
                Some(l3s) => {
                    if !l3s.is_loopback {
                        error!(
                            "the local loopback address sending interface is not a loopback interface"
                        );
                    } else {
                        let debug_msg = format!(
                            "dm: {}, sm: {}, et: {}, l: {}",
                            dst_mac,
                            src_mac,
                            eth_type.to_string().to_lowercase(),
                            l3_payload.len()
                        );
                        // debug!("send loopback packet through {}: {}", if_name, m);
                        let mut l3_payload = l3_payload.to_vec();
                        match eth_type {
                            EtherTypes::Ipv4 => {
                                let mut packet = MutableIpv4Packet::new(&mut l3_payload).ok_or(
                                    PistolError::BuildPacketError {
                                        location: Location::caller().to_string(),
                                    },
                                )?;
                                packet.set_source(Ipv4Addr::LOCALHOST);
                                packet.set_destination(Ipv4Addr::LOCALHOST);
                                for _ in 0..retransmit {
                                    if let Err(e) =
                                        l3s.sender_ipv4.send_to(&packet, Ipv4Addr::LOCALHOST.into())
                                    {
                                        error!("send packet error, {}, {}", debug_msg, e);
                                    }
                                }
                            }
                            EtherTypes::Ipv6 => {
                                let mut packet = MutableIpv6Packet::new(&mut l3_payload).ok_or(
                                    PistolError::BuildPacketError {
                                        location: Location::caller().to_string(),
                                    },
                                )?;
                                packet.set_source(Ipv6Addr::LOCALHOST);
                                packet.set_destination(Ipv6Addr::LOCALHOST);
                                for _ in 0..retransmit {
                                    if let Err(e) =
                                        l3s.sender_ipv6.send_to(&packet, Ipv6Addr::LOCALHOST.into())
                                    {
                                        error!("send packet error, {}, {}", debug_msg, e);
                                    }
                                }
                            }
                            _ => {
                                error!(
                                    "unsupported ether_type for loopback packet: {}, drop it",
                                    eth_type
                                );
                            }
                        }
                    }
                }
                None => error!("failed to find l3_sender for interface {if_name}"),
            }
        } else {
            // normal address
            let l3_payload_len = l3_payload.len();
            let ethernet_buff_len = ETHERNET_HEADER_SIZE + l3_payload_len;
            let mut buff = vec![0u8; ethernet_buff_len];
            let mut ethernet_packet = match MutableEthernetPacket::new(&mut buff) {
                Some(p) => p,
                None => {
                    return Err(PistolError::BuildPacketError {
                        location: Location::caller().to_string(),
                    });
                }
            };
            ethernet_packet.set_destination(dst_mac);
            ethernet_packet.set_source(src_mac);
            ethernet_packet.set_ethertype(eth_type);
            ethernet_packet.set_payload(&l3_payload);

            let debug_msg = format!(
                "dm: {}, sm: {}, et: {}, l: {}",
                dst_mac,
                src_mac,
                eth_type.to_string().to_lowercase(),
                l3_payload.len()
            );

            match self.l2_senders_fast.get_mut(&if_name) {
                Some(inj) => {
                    // If retransmit is 1, it means no retransmission, just send once,
                    // and if retransmit is greater than 1, it means retransmission,
                    // send multiple times (used in flood attack).
                    for _ in 0..retransmit {
                        let free_slots = inj.available_slots();
                        if free_slots == 0 {
                            println!("环形队列已满，无法继续发包");
                        }

                        let mut slot = match inj.allocate(buff.len()) {
                            Some(s) => s,
                            None => return Err(PistolError::AllocateTXFrameFailed),
                        };

                        slot.data_mut()[..buff.len()].copy_from_slice(&buff);
                        slot.set_len(buff.len());
                        slot.send();
                    }

                    if let Err(e) = inj.flush() {
                        error!("flush error, {e}, {debug_msg}")
                    }
                }
                None => error!("failed to find l2_sender for interface {if_name}"),
            }
        }

        Ok(())
    }
    fn send_packet(&mut self, input: SendPacketParam) -> Result<(), PistolError> {
        loop {
            // Avoid sending packets before the receiver is ready,
            // otherwise the sent packets may be lost and can not be received by the receiver.
            if self.l2_receiver_ready {
                // Sleep a while in first time to make sure the receiver is ready to receive packets,
                // since there may be some delay between the receiver is ready and the sender can start sending packets.
                if !self.l2_receiver_ready_sleep {
                    // Sleep 50 millis for every receivers.
                    let mut sleep_millis = self.l2_receiver_count * 100;
                    if sleep_millis > 500 {
                        // If there are too many receivers,
                        // we just sleep 500 millis to avoid sleeping too long.
                        sleep_millis = 500;
                    }

                    thread::sleep(Duration::from_millis(sleep_millis));
                    self.l2_receiver_ready_sleep = true;
                }
                break;
            }
        }

        let l3_payload = input.l3_payload;
        let dst_mac = input.dst_mac;
        let src_mac = input.src_mac;
        let eth_type = input.eth_type;
        let if_name = input.if_name;
        let retransmit = input.retransmit;

        let payload_len = l3_payload.len();
        let ethernet_buff_len = ETHERNET_HEADER_SIZE + payload_len;
        let mut buff = vec![0u8; ethernet_buff_len];
        let mut ethernet_packet = match MutableEthernetPacket::new(&mut buff) {
            Some(p) => p,
            None => {
                return Err(PistolError::BuildPacketError {
                    location: Location::caller().to_string(),
                });
            }
        };
        ethernet_packet.set_destination(dst_mac);
        ethernet_packet.set_source(src_mac);
        ethernet_packet.set_ethertype(eth_type);
        ethernet_packet.set_payload(&l3_payload);

        if dst_mac == src_mac {
            // loopback address
            match self.l3_senders.get_mut(&if_name) {
                Some(l3s) => {
                    if !l3s.is_loopback {
                        error!(
                            "the local loopback address sending interface is not a loopback interface"
                        );
                    } else {
                        let debug_msg = format!(
                            "dm: {}, sm: {}, et: {}, l: {}",
                            dst_mac,
                            src_mac,
                            eth_type.to_string().to_lowercase(),
                            l3_payload.len()
                        );
                        // debug!("send loopback packet through {}: {}", if_name, m);
                        let mut l3_payload = l3_payload.to_vec();
                        match eth_type {
                            EtherTypes::Ipv4 => {
                                let mut packet = MutableIpv4Packet::new(&mut l3_payload).ok_or(
                                    PistolError::BuildPacketError {
                                        location: Location::caller().to_string(),
                                    },
                                )?;
                                packet.set_source(Ipv4Addr::LOCALHOST);
                                packet.set_destination(Ipv4Addr::LOCALHOST);
                                for _ in 0..retransmit {
                                    if let Err(e) =
                                        l3s.sender_ipv4.send_to(&packet, Ipv4Addr::LOCALHOST.into())
                                    {
                                        error!("send packet error, {}, {}", debug_msg, e);
                                    }
                                }
                            }
                            EtherTypes::Ipv6 => {
                                let mut packet = MutableIpv6Packet::new(&mut l3_payload).ok_or(
                                    PistolError::BuildPacketError {
                                        location: Location::caller().to_string(),
                                    },
                                )?;
                                packet.set_source(Ipv6Addr::LOCALHOST);
                                packet.set_destination(Ipv6Addr::LOCALHOST);
                                for _ in 0..retransmit {
                                    if let Err(e) =
                                        l3s.sender_ipv6.send_to(&packet, Ipv6Addr::LOCALHOST.into())
                                    {
                                        error!("send packet error, {}, {}", debug_msg, e);
                                    }
                                }
                            }
                            _ => {
                                error!(
                                    "unsupported ether_type for loopback packet: {}, drop it",
                                    eth_type
                                );
                            }
                        }
                    }
                }
                None => error!("failed to find l3_sender for interface {if_name}"),
            }
        } else {
            // normal address
            let l3_payload_len = l3_payload.len();
            let ethernet_buff_len = ETHERNET_HEADER_SIZE + l3_payload_len;
            let mut buff = vec![0u8; ethernet_buff_len];
            let mut ethernet_packet = match MutableEthernetPacket::new(&mut buff) {
                Some(p) => p,
                None => {
                    return Err(PistolError::BuildPacketError {
                        location: Location::caller().to_string(),
                    });
                }
            };
            ethernet_packet.set_destination(dst_mac);
            ethernet_packet.set_source(src_mac);
            ethernet_packet.set_ethertype(eth_type);
            ethernet_packet.set_payload(&l3_payload);

            let debug_msg = format!(
                "dm: {}, sm: {}, et: {}, l: {}",
                dst_mac,
                src_mac,
                eth_type.to_string().to_lowercase(),
                l3_payload.len()
            );

            match self.l2_senders.get_mut(&if_name) {
                Some(l2s) => {
                    // If retransmit is 1, it means no retransmission, just send once,
                    // and if retransmit is greater than 1, it means retransmission,
                    // send multiple times (used in flood attack).
                    for _ in 0..retransmit {
                        if let Some(r) = l2s.sender.send_to(&buff, None) {
                            match r {
                                Ok(_) => (), // debug!("send packet success, {}", m),
                                Err(e) => error!("send packet error, {}, {}", debug_msg, e),
                            }
                        }
                    }
                }
                None => error!("failed to find l2_sender for interface {if_name}"),
            }
        }

        thread::sleep(Duration::from_nanos(self.send_interval));
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct Pistol {
    if_name: String,
    log_level: Option<Level>,
    timeout: Duration,
    max_retries: usize,
    send_rate: SendRate,
    send_interval: u64, // nanos
    ready_logger: bool,
}

impl Default for Pistol {
    fn default() -> Self {
        Pistol {
            if_name: String::from("all"),          // default if_name is all
            log_level: Some(Level::INFO),          // default log level is INFO
            timeout: Duration::from_secs_f32(1.0), // default timeout is 1.0
            max_retries: 2,                        // default max_retries is 2
            send_rate: SendRate::Medium,           // default send speed is medium
            send_interval: 800_000,                // default send interval is 800k ns
            ready_logger: false,
        }
    }
}

impl Pistol {
    /// Create a new Pistol instance with default settings.
    pub fn new() -> Self {
        Self::default()
    }
    /// Set the interface name for sending and receiving data.
    /// If not set, the program will try to automatically select an appropriate interface.
    pub fn set_interface(&mut self, if_name: &str) {
        self.if_name = if_name.to_string();
    }
    /// Get the interface name for sending and receiving data.
    pub fn get_interface(&self) -> String {
        self.if_name.clone()
    }
    /// Set the interval between each packet send.
    pub fn set_send_interval(&mut self, send_interval: u64) {
        self.send_interval = send_interval;
    }
    /// Get the interval between each packet send.
    pub fn get_send_interval(&self) -> u64 {
        self.send_interval
    }
    /// Set log level for tracing.
    pub fn set_log_level(&mut self, log_level: &str) {
        let log_level = match log_level.to_lowercase().as_str() {
            "debug" => Some(Level::DEBUG),
            "warn" => Some(Level::WARN),
            "info" => Some(Level::INFO),
            "none" => None,
            _ => {
                warn!("unknown log_level: {}, set it to [info] now", log_level);
                Some(Level::INFO)
            }
        };
        self.log_level = log_level;
    }
    /// Get log level for tracing.
    pub fn get_log_level(&self) -> Option<Level> {
        self.log_level
    }
    /// Set the timeout (sec) value for receiving and sending packets.
    pub fn set_timeout(&mut self, timeout: f32) {
        self.timeout = Duration::from_secs_f32(timeout);
    }
    /// Get the timeout (sec) value for receiving and sending packets.
    pub fn get_timeout(&self) -> Duration {
        self.timeout
    }
    /// Set the maximum number of max_retries to send packets to each target.
    pub fn set_max_retries(&mut self, max_retries: usize) {
        if max_retries > 0 {
            self.max_retries = max_retries;
        } else {
            warn!("max_retries must be greater than 0, set it to default value 2 now");
            self.max_retries = 2;
        }
    }
    /// Get the maximum number of max_retries to send packets to each target.
    pub fn get_max_retries(&self) -> usize {
        self.max_retries
    }
    /// Set the sending speed for sending packets,
    /// which may affect the success rate of receiving packets.
    pub fn set_send_rate(&mut self, speed: SendRate) {
        self.send_rate = speed;
    }
    /// Get the sending speed.
    pub fn get_send_rate(&self) -> SendRate {
        self.send_rate
    }
    fn init_logger(&mut self) {
        if !self.ready_logger {
            if let Some(log_level) = self.log_level {
                let subscriber = FmtSubscriber::builder()
                    .with_ansi(false)
                    .compact()
                    .with_max_level(log_level)
                    .finish();
                if let Err(e) = tracing::subscriber::set_global_default(subscriber) {
                    error!("failed to set global default subscriber: {}", e);
                }
            }
            self.ready_logger = true;
        } else {
            warn!("the logger has already been initialized");
        }
    }
    /* Scan */
    /// ARP Scan (IPv4) or NDP NS Scan (IPv6).
    /// This will sends ARP packet or NDP NS packet to hosts on the local network and displays any responses that are received.
    /// It is similar to the `arp-scan` tool.
    /// ```rust
    /// use pistol::Pistol;
    /// use pistol::Target;
    ///
    /// fn main() {
    ///     let mut pistol = Pistol::new();
    ///     pistol.set_threads(512);
    ///     // set the timeout same as `arp-scan`
    ///     pistol.set_timeout(0.5);
    ///     // set the max_retries same as `arp-scan`
    ///     pistol.set_max_retries(2);
    ///     let targets = Target::from_subnet("192.168.5.0/24", None).unwrap();
    ///     let ret = pistol.mac_scan(&targets).unwrap();
    ///     println!("{}", ret);
    /// }
    /// ```
    /// Compare the speed with arp-scan.
    /// pistol:
    /// ```
    /// +--------+---------------+-------------------+--------+-----------+
    /// |                   Mac Scans (max_retries: 2)                    |
    /// +--------+---------------+-------------------+--------+-----------+
    /// |  seq   |     addr      |        mac        |  oui   |  retries  |
    /// +--------+---------------+-------------------+--------+-----------+
    /// |   1    |  192.168.5.1  | 00:50:56:c0:00:08 | VMware |     1     |
    /// +--------+---------------+-------------------+--------+-----------+
    /// |   2    |  192.168.5.2  | 00:50:56:ea:b6:ec | VMware |     1     |
    /// +--------+---------------+-------------------+--------+-----------+
    /// |   3    | 192.168.5.78  | 00:0c:29:cf:62:2f | VMware |     1     |
    /// +--------+---------------+-------------------+--------+-----------+
    /// |   4    | 192.168.5.78  | 00:0c:29:cf:62:39 | VMware | 1 (DUP-2) |
    /// +--------+---------------+-------------------+--------+-----------+
    /// |   5    | 192.168.5.131 | 00:0c:29:cf:62:2f | VMware |     1     |
    /// +--------+---------------+-------------------+--------+-----------+
    /// |   6    | 192.168.5.131 | 00:0c:29:cf:62:39 | VMware | 1 (DUP-2) |
    /// +--------+---------------+-------------------+--------+-----------+
    /// |   7    | 192.168.5.254 | 00:50:56:f9:e5:ea | VMware |     1     |
    /// +--------+---------------+-------------------+--------+-----------+
    /// | total cost: 1.49s, alive hosts: 7                               |
    /// +--------+---------------+-------------------+--------+-----------+
    /// ```
    /// arp-scan:
    /// ```
    /// ➜  pistol-rs git:(dev) ✗ sudo arp-scan 192.168.5.0/24
    /// Interface: ens33, type: EN10MB, MAC: 00:0c:29:ec:d0:37, IPv4: 192.168.5.3
    /// Starting arp-scan 1.10.0 with 256 hosts (https://github.com/royhills/arp-scan)
    /// 192.168.5.1     00:50:56:c0:00:08       VMware, Inc.
    /// 192.168.5.2     00:50:56:ea:b6:ec       VMware, Inc.
    /// 192.168.5.78    00:0c:29:cf:62:2f       VMware, Inc.
    /// 192.168.5.78    00:0c:29:cf:62:39       VMware, Inc. (DUP: 2)
    /// 192.168.5.131   00:0c:29:cf:62:2f       VMware, Inc.
    /// 192.168.5.131   00:0c:29:cf:62:39       VMware, Inc. (DUP: 2)
    /// 192.168.5.254   00:50:56:f9:e5:ea       VMware, Inc.
    ///
    /// 7 packets received by filter, 0 packets dropped by kernel
    /// Ending arp-scan 1.10.0: 256 hosts scanned in 2.043 seconds (125.31 hosts/sec). 5 responded
    /// ```
    pub fn mac_scan(&mut self, targets: &[MacScanTarget]) -> Result<MacScans, PistolError> {
        self.init_logger();
        scan::mac_scan(
            targets,
            self.send_interval,
            &self.if_name,
            self.timeout,
            self.max_retries,
            self.send_rate,
        )
    }
    /// The raw version of arp_scan function.
    /// It sends an ARP request to the target IPv4 address and waits for a reply.
    /// If a reply is received within the specified timeout, it returns the MAC address of the target and the duration taken for the scan.
    pub fn arp_scan_raw(
        &mut self,
        dst_ipv4: Ipv4Addr,
    ) -> Result<(Vec<MacAddr>, Duration), PistolError> {
        self.init_logger();
        scan::arp_scan_raw(
            dst_ipv4,
            self.send_interval,
            &self.if_name,
            self.timeout,
            self.max_retries,
        )
    }
    /// The raw version of ndp_ns_scan function.
    /// It sends an NDP Neighbor Solicitation to the target IPv6 address and waits for a reply.
    /// If a reply is received within the specified timeout,
    /// it returns the MAC address of the target and the duration taken for the scan.
    pub fn ndp_ns_scan_raw(
        &mut self,
        dst_ipv6: Ipv6Addr,
    ) -> Result<(Vec<MacAddr>, Duration), PistolError> {
        self.init_logger();
        scan::ndp_ns_scan_raw(
            dst_ipv6,
            self.send_interval,
            &self.if_name,
            self.timeout,
            self.max_retries,
        )
    }
    /// TCP ACK Scan.
    /// This scan is different than the others discussed so far in
    /// that it never determines open (or even open|filtered) ports.
    /// It is used to map out firewall rulesets,
    /// determining whether they are stateful or not and which ports are filtered.
    /// When scanning unfiltered systems, open and closed ports will both return a RST packet.
    /// We then labels them as unfiltered, meaning that they are reachable by the ACK packet,
    /// but whether they are open or closed is undetermined.
    /// Ports that don't respond, or send certain ICMP error messages back, are labeled filtered.
    pub fn tcp_ack_scan(&mut self, targets: &[PortScanTarget]) -> Result<PortScans, PistolError> {
        self.init_logger();
        let (targets, dur) = PortScanTargetWithNetInfo::infer_multi(
            targets,
            self.send_interval,
            self.timeout,
            self.max_retries,
            self.send_rate,
        )?;
        let mut ret = scan::tcp_ack_scan(
            targets,
            self.send_interval,
            &self.if_name,
            self.timeout,
            self.max_retries,
            self.send_rate,
        )?;
        ret.layer2_cost = dur;
        Ok(ret)
    }
    /// The raw version of tcp_ack_scan function.
    /// It sends a TCP ACK packet to the target IP address and port, and waits for a response.
    /// Based on the response received (or lack thereof),
    /// it determines the port status (Open, Closed, Filtered, Unfiltered)
    /// and the duration taken for the scan.
    pub fn tcp_ack_scan_raw(
        &mut self,
        dst_addr: IpAddr,
        dst_port: u16,
        src_addr: Option<IpAddr>,
        src_port: Option<u16>,
    ) -> Result<PortScans, PistolError> {
        self.init_logger();
        let (target, dur) = PortScanTargetWithNetInfo::infer_single(
            dst_addr,
            dst_port,
            src_addr,
            src_port,
            self.send_interval,
            self.timeout,
        )?;
        let mut ret = scan::tcp_ack_scan(
            vec![target],
            self.send_interval,
            &self.if_name,
            self.timeout,
            self.max_retries,
            self.send_rate,
        )?;
        ret.layer2_cost = dur;
        Ok(ret)
    }
    /// TCP Connect() Scan.
    /// This is the most basic form of TCP scanning.
    /// The connect() system call provided by your operating system
    /// is used to open a connection to every interesting port on the machine.
    /// If the port is listening, connect() will succeed, otherwise the port isn't reachable.
    /// One strong advantage to this technique is that you don't need any special privileges.
    /// Any user on most UNIX boxes is free to use this call.
    /// Another advantage is speed.
    /// While making a separate connect() call for every targeted port
    /// in a linear fashion would take ages over a slow connection,
    /// you can hasten the scan by using many sockets in parallel.
    /// Using non-blocking I/O allows you to set a low time-out period and watch all the sockets at once.
    /// This is the fastest scanning method supported by nmap, and is available with the -t (TCP) option.
    /// The big downside is that this sort of scan is easily detectable and filterable.
    /// The target hosts logs will show a bunch of connection and error messages
    /// for the services which take the connection and then have it immediately shutdown.
    /// Note: this method will use multiple threads to send packets in parallel,
    /// so it very cause a expansive system cost.
    pub fn tcp_connect_scan(
        &mut self,
        targets: &[PortScanTarget],
    ) -> Result<PortScans, PistolError> {
        self.init_logger();
        // we do not need to get mac info for tcp connect scan,
        // since we will use the operating system's TCP stack to send packets.
        let mut scan_targets = Vec::new();
        for t in targets {
            let mut net_info = NetInfo::fake();
            net_info.is_valid = true;
            let p = PortScanTargetWithNetInfo {
                net_info: net_info.clone(),
                dst_ports: t.dst_ports.clone(),
                src_port: t.src_port,
            };
            scan_targets.push(p);
        }
        let mut ret =
            scan::tcp_connect_scan(scan_targets, self.timeout, self.max_retries, self.send_rate)?;
        ret.layer2_cost = Duration::ZERO;
        Ok(ret)
    }
    /// The raw version of tcp_connect_scan function.
    /// It max_retries to establish a TCP connection to the specified destination address and port.
    /// If the connection is successful, it indicates that the port is open.
    /// If the connection is refused, it indicates that the port is closed.
    /// If there is no response within the specified timeout, it indicates that the port is filtered
    pub fn tcp_connect_scan_raw(
        &mut self,
        _dst_addr: IpAddr,
        dst_port: u16,
        _src_addr: Option<IpAddr>,
        src_port: Option<u16>,
    ) -> Result<PortScans, PistolError> {
        self.init_logger();
        // we do not need to get mac info for tcp connect scan,
        // since we will use the operating system's TCP stack to send packets.
        let mut net_info = NetInfo::fake();
        net_info.is_valid = true;
        let scan_target = PortScanTargetWithNetInfo {
            net_info: net_info.clone(),
            dst_ports: vec![dst_port],
            src_port,
        };
        let mut ret = scan::tcp_connect_scan(
            vec![scan_target],
            self.timeout,
            self.max_retries,
            self.send_rate,
        )?;
        ret.layer2_cost = Duration::ZERO;
        Ok(ret)
    }
    /// TCP FIN Scan.
    /// There are times when even SYN scanning isn't clandestine enough.
    /// Some firewalls and packet filters watch for SYNs to an unallowed port,
    /// and programs like synlogger and Courtney are available to detect these scans.
    /// FIN packets, on the other hand, may be able to pass through unmolested.
    /// This scanning technique was featured in detail by Uriel Maimon in Phrack 49, article 15.
    /// The idea is that closed ports tend to reply to your FIN packet with the proper RST.
    /// Open ports, on the other hand, tend to ignore the packet in question.
    /// This is a bug in TCP implementations and so it isn't 100% reliable
    /// (some systems, notably Micro$oft boxes, seem to be immune).
    /// When scanning systems compliant with this RFC text,
    /// any packet not containing SYN, RST,
    /// or ACK bits will result in a returned RST
    /// if the port is closed and no response at all if the port is open.
    /// As long as none of those three bits are included,
    /// any combination of the other three (FIN, PSH, and URG) are OK.
    pub fn tcp_fin_scan(&mut self, targets: &[PortScanTarget]) -> Result<PortScans, PistolError> {
        self.init_logger();
        let (net_infos, dur) = PortScanTargetWithNetInfo::infer_multi(
            targets,
            self.send_interval,
            self.timeout,
            self.max_retries,
            self.send_rate,
        )?;
        let mut ret = scan::tcp_fin_scan(
            net_infos,
            self.send_interval,
            &self.if_name,
            self.timeout,
            self.max_retries,
            self.send_rate,
        )?;
        ret.layer2_cost = dur;
        Ok(ret)
    }
    /// The raw version of tcp_fin_scan function.
    /// It sends a TCP FIN packet to the target IP address and port, and waits for a response.
    /// Based on the response received (or lack thereof),
    /// it determines the port status (Open, Closed, Filtered) and the duration taken for the scan.
    pub fn tcp_fin_scan_raw(
        &mut self,
        dst_addr: IpAddr,
        dst_port: u16,
        src_addr: Option<IpAddr>,
        src_port: Option<u16>,
    ) -> Result<PortScans, PistolError> {
        self.init_logger();
        let (scan_target, dur) = PortScanTargetWithNetInfo::infer_single(
            dst_addr,
            dst_port,
            src_addr,
            src_port,
            self.send_interval,
            self.timeout,
        )?;
        let mut ret = scan::tcp_fin_scan(
            vec![scan_target],
            self.send_interval,
            &self.if_name,
            self.timeout,
            self.max_retries,
            self.send_rate,
        )?;
        ret.layer2_cost = dur;
        Ok(ret)
    }
    /// TCP Maimon Scan.
    /// The Maimon scan is named after its discoverer, Uriel Maimon.
    /// He described the technique in Phrack Magazine issue #49 (November 1996).
    /// This technique is exactly the same as NULL, FIN, and Xmas scan, except that the probe is FIN/ACK.
    /// According to RFC 793 (TCP),
    /// a RST packet should be generated in response to such a probe whether the port is open or closed.
    /// However, Uriel noticed that many BSD-derived systems simply drop the packet if the port is open.
    pub fn tcp_maimon_scan(
        &mut self,
        targets: &[PortScanTarget],
    ) -> Result<PortScans, PistolError> {
        self.init_logger();
        let (scan_targets, dur) = PortScanTargetWithNetInfo::infer_multi(
            targets,
            self.send_interval,
            self.timeout,
            self.max_retries,
            self.send_rate,
        )?;
        let mut ret = scan::tcp_maimon_scan(
            scan_targets,
            self.send_interval,
            &self.if_name,
            self.timeout,
            self.max_retries,
            self.send_rate,
        )?;
        ret.layer2_cost = dur;
        Ok(ret)
    }
    /// The raw version of tcp_maimon_scan function.
    /// It sends a TCP Maimon packet (FIN/ACK) to the target IP address and port,
    /// and waits for a response. Based on the response received (or lack thereof),
    /// it determines the port status (Open, Closed, Filtered) and the duration taken for the scan.
    pub fn tcp_maimon_scan_raw(
        &mut self,
        dst_addr: IpAddr,
        dst_port: u16,
        src_addr: Option<IpAddr>,
        src_port: Option<u16>,
    ) -> Result<PortScans, PistolError> {
        self.init_logger();
        let (scan_target, dur) = PortScanTargetWithNetInfo::infer_single(
            dst_addr,
            dst_port,
            src_addr,
            src_port,
            self.send_interval,
            self.timeout,
        )?;
        let mut ret = scan::tcp_maimon_scan(
            vec![scan_target],
            self.send_interval,
            &self.if_name,
            self.timeout,
            self.max_retries,
            self.send_rate,
        )?;
        ret.layer2_cost = dur;
        Ok(ret)
    }
    /// TCP Null Scan.
    /// Does not set any bits (TCP flag header is 0).
    /// When scanning systems compliant with this RFC text,
    /// any packet not containing SYN, RST,
    /// or ACK bits will result in a returned RST if the port is closed
    /// and no response at all if the port is open.
    /// As long as none of those three bits are included,
    /// any combination of the other three (FIN, PSH, and URG) are OK.
    pub fn tcp_null_scan(
        &mut self,
        targets: &[PortScanTarget],
        _src_addr: Option<IpAddr>,
        _src_port: Option<u16>,
    ) -> Result<PortScans, PistolError> {
        self.init_logger();
        let (scan_targets, dur) = PortScanTargetWithNetInfo::infer_multi(
            targets,
            self.send_interval,
            self.timeout,
            self.max_retries,
            self.send_rate,
        )?;
        let mut ret = scan::tcp_null_scan(
            scan_targets,
            self.send_interval,
            &self.if_name,
            self.timeout,
            self.max_retries,
            self.send_rate,
        )?;
        ret.layer2_cost = dur;
        Ok(ret)
    }
    /// The raw version of tcp_null_scan function.
    /// It sends a TCP Null packet (no flags set) to the target IP address and port,
    /// and waits for a response. Based on the response received (or lack thereof),
    /// it determines the port status (Open, Closed, Filtered) and the duration taken for the scan.
    pub fn tcp_null_scan_raw(
        &mut self,
        dst_addr: IpAddr,
        dst_port: u16,
        src_addr: Option<IpAddr>,
        src_port: Option<u16>,
    ) -> Result<PortScans, PistolError> {
        self.init_logger();
        let (scan_target, dur) = PortScanTargetWithNetInfo::infer_single(
            dst_addr,
            dst_port,
            src_addr,
            src_port,
            self.send_interval,
            self.timeout,
        )?;
        let mut ret = scan::tcp_null_scan(
            vec![scan_target],
            self.send_interval,
            &self.if_name,
            self.timeout,
            self.max_retries,
            self.send_rate,
        )?;
        ret.layer2_cost = dur;
        Ok(ret)
    }
    /// TCP SYN Scan.
    /// This technique is often referred to as "half-open" scanning,
    /// because you don't open a full TCP connection.
    /// You send a SYN packet, as if you are going to open a real connection and wait for a response.
    /// A SYN|ACK indicates the port is listening.
    /// A RST is indicative of a non-listener.
    /// If a SYN|ACK is received,
    /// you immediately send a RST to tear down the connection (actually the kernel does this for us).
    /// The primary advantage to this scanning technique is that fewer sites will log it.
    /// Unfortunately you need root privileges to build these custom SYN packets.
    /// SYN scan is the default and most popular scan option for good reason.
    /// It can be performed quickly,
    /// scanning thousands of ports per second on a fast network not hampered by intrusive firewalls.
    /// SYN scan is relatively unobtrusive and stealthy, since it never completes TCP connections.
    /// ```rust
    /// use pistol::Pistol;
    /// use pistol::Target;
    ///
    /// fn main() {
    /// let mut pistol = Pistol::new();
    ///     pistol.set_max_retries(1);
    ///     pistol.set_timeout(0.5);
    ///     // pistol.set_log_level("debug");

    ///     let src_ipv4 = None;
    ///     let src_port = None;
    ///     let dst_ports: Vec<u16> = (22..10240).collect();
    ///     // let dst_ports: Vec<u16> = (22..1024).collect();
    ///     let targets = vec![Target::new(
    ///         Ipv4Addr::new(192, 168, 5, 78).into(),
    ///         // Some(vec![22, 80, 443]),
    ///         Some(dst_ports),
    ///     )];
    ///     let ret = pistol.tcp_syn_scan(&targets, src_ipv4, src_port).unwrap();
    ///     println!("{}", ret.as_str(true));
    /// }
    /// ```
    /// The output of pistol tcp syn scan.
    /// ```
    ///
    /// ```
    ///
    /// Compare the speed with nmap.
    /// ```
    /// ➜  pistol-rs git:(dev) ✗ time sudo nmap -p 22-10240 -sS 192.168.5.131
    /// Starting Nmap 7.95 ( https://nmap.org ) at 2026-11-26 16:34 CST
    /// Nmap scan report for 192.168.5.131
    /// Host is up (0.00081s latency).
    /// Not shown: 10216 closed tcp ports (reset)
    /// PORT     STATE SERVICE
    /// 22/tcp   open  ssh
    /// 80/tcp   open  http
    /// 8080/tcp open  http-proxy
    /// MAC Address: 00:0C:29:CF:62:2F (VMware)
    ///
    /// Nmap done: 1 IP address (1 host up) scanned in 14.35 seconds
    /// sudo nmap -p 22-10240 -sS 192.168.5.131  0.02s user 0.01s system 0% cpu 14.428 total
    /// ```
    pub fn tcp_syn_scan(&mut self, targets: &[PortScanTarget]) -> Result<PortScans, PistolError> {
        self.init_logger();
        let (scan_targets, dur) = PortScanTargetWithNetInfo::infer_multi(
            targets,
            self.send_interval,
            self.timeout,
            self.max_retries,
            self.send_rate,
        )?;
        let mut ret = scan::tcp_syn_scan(
            scan_targets,
            self.send_interval,
            &self.if_name,
            self.timeout,
            self.max_retries,
            self.send_rate,
        )?;
        ret.layer2_cost = dur;
        Ok(ret)
    }
    /// The raw version of tcp_syn_scan function.
    /// It sends a TCP SYN packet to the target IP address and port, and waits for a response.
    /// Based on the response received (or lack thereof),
    /// it determines the port status (Open, Closed, Filtered) and the duration taken for the scan.
    pub fn tcp_syn_scan_raw(
        &mut self,
        dst_addr: IpAddr,
        dst_port: u16,
        src_addr: Option<IpAddr>,
        src_port: Option<u16>,
    ) -> Result<PortScans, PistolError> {
        self.init_logger();
        let (scan_target, dur) = PortScanTargetWithNetInfo::infer_single(
            dst_addr,
            dst_port,
            src_addr,
            src_port,
            self.send_interval,
            self.timeout,
        )?;
        let mut ret = scan::tcp_syn_scan(
            vec![scan_target],
            self.send_interval,
            &self.if_name,
            self.timeout,
            self.max_retries,
            self.send_rate,
        )?;
        ret.layer2_cost = dur;
        Ok(ret)
    }
    /// Performance optimization test.
    pub fn tcp_send_test(
        &mut self,
        dst_addr: IpAddr,
        dst_port: u16,
        src_addr: Option<IpAddr>,
        src_port: Option<u16>,
    ) -> Result<(), PistolError> {
        self.init_logger();
        let (scan_target, _dur) = PortScanTargetWithNetInfo::infer_single(
            dst_addr,
            dst_port,
            src_addr,
            src_port,
            self.send_interval,
            self.timeout,
        )?;
        scan::tcp_send_test(scan_target, &self.if_name, self.timeout, self.max_retries)?;
        Ok(())
    }
    /// TCP Window Scan.
    /// Window scan is exactly the same as ACK scan except
    /// that it exploits an implementation detail of certain systems
    /// to differentiate open ports from closed ones,
    /// rather than always printing unfiltered when a RST is returned.
    /// It does this by examining the TCP Window value of the RST packets returned.
    /// On some systems, open ports use a positive window size (even for RST packets)
    /// while closed ones have a zero window.
    /// Window scan sends the same bare ACK probe as ACK scan.
    pub fn tcp_window_scan(
        &mut self,
        targets: &[PortScanTarget],
    ) -> Result<PortScans, PistolError> {
        self.init_logger();
        let (scan_targets, dur) = PortScanTargetWithNetInfo::infer_multi(
            targets,
            self.send_interval,
            self.timeout,
            self.max_retries,
            self.send_rate,
        )?;
        let mut ret = scan::tcp_window_scan(
            scan_targets,
            self.send_interval,
            &self.if_name,
            self.timeout,
            self.max_retries,
            self.send_rate,
        )?;
        ret.layer2_cost = dur;
        Ok(ret)
    }
    /// The raw version of tcp_window_scan function.
    /// It sends a TCP Window packet to the target IP address and port, and waits for a response.
    /// Based on the response received (or lack thereof),
    /// it determines the port status (Open, Closed, Filtered) and the duration taken for the scan.
    pub fn tcp_window_scan_raw(
        &mut self,
        dst_addr: IpAddr,
        dst_port: u16,
        src_addr: Option<IpAddr>,
        src_port: Option<u16>,
    ) -> Result<PortScans, PistolError> {
        self.init_logger();
        let (scan_target, dur) = PortScanTargetWithNetInfo::infer_single(
            dst_addr,
            dst_port,
            src_addr,
            src_port,
            self.send_interval,
            self.timeout,
        )?;
        let mut ret = scan::tcp_window_scan(
            vec![scan_target],
            self.send_interval,
            &self.if_name,
            self.timeout,
            self.max_retries,
            self.send_rate,
        )?;
        ret.layer2_cost = dur;
        Ok(ret)
    }
    /// TCP Xmas Scan.
    /// Sets the FIN, PSH, and URG flags, lighting the packet up like a Christmas tree.
    /// When scanning systems compliant with this RFC text,
    /// any packet not containing SYN, RST, or ACK bits will result in a returned RST
    /// if the port is closed and no response at all if the port is open.
    /// As long as none of those three bits are included,
    /// any combination of the other three (FIN, PSH, and URG) are OK.
    pub fn tcp_xmas_scan(&mut self, targets: &[PortScanTarget]) -> Result<PortScans, PistolError> {
        self.init_logger();
        let (scan_targets, dur) = PortScanTargetWithNetInfo::infer_multi(
            targets,
            self.send_interval,
            self.timeout,
            self.max_retries,
            self.send_rate,
        )?;
        let mut ret = scan::tcp_xmas_scan(
            scan_targets,
            self.send_interval,
            &self.if_name,
            self.timeout,
            self.max_retries,
            self.send_rate,
        )?;
        ret.layer2_cost = dur;
        Ok(ret)
    }
    /// The raw version of tcp_xmas_scan function.
    /// It sends a TCP Xmas packet (FIN, PSH, URG flags set) to the target IP address and port,
    /// and waits for a response. Based on the response received (or lack thereof),
    /// it determines the port status (Open, Closed, Filtered) and the duration taken for the scan.
    pub fn tcp_xmas_scan_raw(
        &mut self,
        dst_addr: IpAddr,
        dst_port: u16,
        src_addr: Option<IpAddr>,
        src_port: Option<u16>,
    ) -> Result<PortScans, PistolError> {
        self.init_logger();
        let (scan_target, dur) = PortScanTargetWithNetInfo::infer_single(
            dst_addr,
            dst_port,
            src_addr,
            src_port,
            self.send_interval,
            self.timeout,
        )?;
        let mut ret = scan::tcp_xmas_scan(
            vec![scan_target],
            self.send_interval,
            &self.if_name,
            self.timeout,
            self.max_retries,
            self.send_rate,
        )?;
        ret.layer2_cost = dur;
        Ok(ret)
    }
    /// UDP Scan.
    /// While most popular services on the Internet run over the TCP protocol,
    /// UDP services are widely deployed.
    /// DNS, SNMP, and DHCP (registered ports 53, 161/162, and 67/68) are three of the most common.
    /// Because UDP scanning is generally slower and more difficult than TCP,
    /// some security auditors ignore these ports.
    /// This is a mistake, as exploitable UDP services are quite common
    /// and attackers certainly don't ignore the whole protocol.
    /// UDP scan works by sending a UDP packet to every targeted port.
    /// For most ports, this packet will be empty (no payload),
    /// but for a few of the more common ports a protocol-specific payload will be sent.
    /// Based on the response, or lack thereof, the port is assigned to one of four states.
    pub fn udp_scan(&mut self, targets: &[PortScanTarget]) -> Result<PortScans, PistolError> {
        self.init_logger();
        let (scan_targets, dur) = PortScanTargetWithNetInfo::infer_multi(
            targets,
            self.send_interval,
            self.timeout,
            self.max_retries,
            self.send_rate,
        )?;
        let mut ret = scan::udp_scan(
            scan_targets,
            self.send_interval,
            &self.if_name,
            self.timeout,
            self.max_retries,
            self.send_rate,
        )?;
        ret.layer2_cost = dur;
        Ok(ret)
    }
    /// The raw version of udp_scan function.
    /// It sends a UDP packet to the target IP address and port, and waits for a response.
    /// Based on the response received (or lack thereof),
    /// it determines the port status (Open, Closed, Filtered, Unfiltered)
    /// and the duration taken for the scan.
    pub fn udp_scan_raw(
        &mut self,
        dst_addr: IpAddr,
        dst_port: u16,
        src_addr: Option<IpAddr>,
        src_port: Option<u16>,
    ) -> Result<PortScans, PistolError> {
        self.init_logger();
        let (scan_target, dur) = PortScanTargetWithNetInfo::infer_single(
            dst_addr,
            dst_port,
            src_addr,
            src_port,
            self.send_interval,
            self.timeout,
        )?;
        let mut ret = scan::udp_scan(
            vec![scan_target],
            self.send_interval,
            &self.if_name,
            self.timeout,
            self.max_retries,
            self.send_rate,
        )?;
        ret.layer2_cost = dur;
        Ok(ret)
    }
    /* Ping */
    /// ICMP Ping (Address Mask Request).
    /// (Note: in my local test, this request did not return any reply).
    /// While echo request is the standard ICMP ping query, Nmap does not stop there.
    /// The ICMP standards (RFC 792 and RFC 950 ) also specify timestamp request,
    /// information request, and address mask request packets as codes 13, 15, and 17,
    /// respectively. While the ostensible purpose for these queries is to learn information such
    /// as address masks and current times, they can easily be used for host discovery.
    /// A system that replies is up and available.
    /// Nmap does not currently implement information request packets,
    /// as they are not widely supported. RFC 1122 insists that "a host SHOULD NOT implement these messages".
    /// Timestamp and address mask queries can be sent with the -PP and -PM options, respectively.
    /// A timestamp reply (ICMP code 14) or address mask reply (code 18) discloses
    /// that the host is available.
    /// These two queries can be valuable when administrators specifically block echo request packets
    /// while forgetting that other ICMP queries can be used for the same purpose.
    pub fn icmp_address_mask_ping(
        &mut self,
        targets: &[IcmpPingTarget],
    ) -> Result<HostPings, PistolError> {
        self.init_logger();
        let (ping_targets, dur) = PingTargetWithNetInfo::infer_icmp_multi(
            targets,
            self.send_interval,
            self.timeout,
            self.max_retries,
            self.send_rate,
        )?;
        let mut ret = ping::icmp_address_mask_ping(
            ping_targets,
            self.send_interval,
            &self.if_name,
            self.timeout,
            self.max_retries,
            self.send_rate,
        )?;
        ret.layer2_cost = dur;
        Ok(ret)
    }
    /// The raw version of icmp_address_mask_ping function.
    /// It sends an ICMP Address Mask Request to the target IP address
    /// and waits for a reply. If a reply is received within the specified timeout,
    /// it returns the PingStatus indicating whether the host is reachable.
    pub fn icmp_address_mask_ping_raw(
        &mut self,
        dst_addr: IpAddr,
        src_addr: Option<IpAddr>,
    ) -> Result<HostPings, PistolError> {
        self.init_logger();
        let (ping_target, dur) = PingTargetWithNetInfo::infer_icmp_single(
            dst_addr,
            src_addr,
            self.send_interval,
            self.timeout,
        )?;
        let mut ret = ping::icmp_address_mask_ping(
            vec![ping_target],
            self.send_interval,
            &self.if_name,
            self.timeout,
            self.max_retries,
            self.send_rate,
        )?;
        ret.layer2_cost = dur;
        Ok(ret)
    }
    /// ICMP Ping (Standard Echo Request).
    /// In addition to the unusual TCP and UDP host discovery types discussed previously,
    /// we can send the standard packets sent by the ubiquitous ping program.
    /// We sends an ICMP type 8 (echo request) packet to the target IP addresses,
    /// expecting a type 0 (echo reply) in return from available hosts.
    /// As noted at the beginning of this chapter, many hosts and firewalls now block these packets,
    /// rather than responding as required by RFC 1122.
    /// For this reason, ICMP-only scans are rarely reliable enough against unknown targets over the Internet.
    /// But for system administrators monitoring an internal network,
    /// this can be a practical and efficient approach.
    pub fn icmp_echo_ping(&mut self, targets: &[IcmpPingTarget]) -> Result<HostPings, PistolError> {
        self.init_logger();
        let (ping_targets, dur) = PingTargetWithNetInfo::infer_icmp_multi(
            targets,
            self.send_interval,
            self.timeout,
            self.max_retries,
            self.send_rate,
        )?;
        let mut ret = ping::icmp_echo_ping(
            ping_targets,
            self.send_interval,
            &self.if_name,
            self.timeout,
            self.max_retries,
            self.send_rate,
        )?;
        ret.layer2_cost = dur;
        Ok(ret)
    }
    /// The raw version of icmp_echo_ping function.
    /// It sends an ICMP Echo Request to the target IP address
    /// and waits for a reply. If a reply is received within the specified timeout,
    /// it returns the PingStatus indicating whether the host is reachable.
    pub fn icmp_echo_ping_raw(
        &mut self,
        dst_addr: IpAddr,
        src_addr: Option<IpAddr>,
    ) -> Result<HostPings, PistolError> {
        self.init_logger();
        let (ping_target, dur) = PingTargetWithNetInfo::infer_icmp_single(
            dst_addr,
            src_addr,
            self.send_interval,
            self.timeout,
        )?;
        let mut ret = ping::icmp_echo_ping(
            vec![ping_target],
            self.send_interval,
            &self.if_name,
            self.timeout,
            self.max_retries,
            self.send_rate,
        )?;
        ret.layer2_cost = dur;
        Ok(ret)
    }
    /// ICMP Ping (Timestamp Request).
    /// While echo request is the standard ICMP ping query, Nmap does not stop there.
    /// The ICMP standards (RFC 792 and RFC 950 ) also specify timestamp request,
    /// information request, and address mask request packets as codes 13, 15, and 17,
    /// respectively. While the ostensible purpose for these queries is to learn information such
    /// as address masks and current times, they can easily be used for host discovery.
    /// A system that replies is up and available.
    /// Nmap does not currently implement information request packets,
    /// as they are not widely supported. RFC 1122 insists that "a host SHOULD NOT implement these messages".
    /// Timestamp and address mask queries can be sent with the -PP and -PM options, respectively.
    /// A timestamp reply (ICMP code 14) or address mask reply (code 18) discloses that the host is available.
    /// These two queries can be valuable when administrators specifically block echo request packets
    /// while forgetting that other ICMP queries can be used for the same purpose.
    pub fn icmp_timestamp_ping(
        &mut self,
        targets: &[IcmpPingTarget],
    ) -> Result<HostPings, PistolError> {
        self.init_logger();
        let (ping_targets, dur) = PingTargetWithNetInfo::infer_icmp_multi(
            targets,
            self.send_interval,
            self.timeout,
            self.max_retries,
            self.send_rate,
        )?;
        let mut ret = ping::icmp_timestamp_ping(
            ping_targets,
            self.send_interval,
            &self.if_name,
            self.timeout,
            self.max_retries,
            self.send_rate,
        )?;
        ret.layer2_cost = dur;
        Ok(ret)
    }
    /// The raw version of icmp_timestamp_ping function.
    /// It sends an ICMP Timestamp Request to the target IP address
    /// and waits for a reply. If a reply is received within the specified timeout,
    /// it returns the PingStatus indicating whether the host is reachable.
    pub fn icmp_timestamp_ping_raw(
        &mut self,
        dst_ipv4: Ipv4Addr,
        src_ipv4: Option<Ipv4Addr>,
    ) -> Result<HostPings, PistolError> {
        self.init_logger();
        let dst_addr = IpAddr::V4(dst_ipv4);
        let src_addr = match src_ipv4 {
            Some(ipv4) => Some(IpAddr::V4(ipv4)),
            None => None,
        };
        let (ping_target, dur) = PingTargetWithNetInfo::infer_icmp_single(
            dst_addr,
            src_addr,
            self.send_interval,
            self.timeout,
        )?;
        let mut ret = ping::icmp_timestamp_ping(
            vec![ping_target],
            self.send_interval,
            &self.if_name,
            self.timeout,
            self.max_retries,
            self.send_rate,
        )?;
        ret.layer2_cost = dur;
        Ok(ret)
    }
    /// ICMPv6 Ping (Standard Echo Request).
    /// Sends an ICMPv6 type 128 (echo request) packet (IPv6).
    /// In addition to the unusual TCP and UDP host discovery types discussed previously,
    /// we can send the standard packets sent by the ubiquitous ping program.
    /// We sends an ICMPv6 type 128 (echo request) packet to the target IP addresses,
    /// expecting a type 129 (echo reply) in return from available hosts.
    /// As noted at the beginning of this chapter, many hosts and firewalls now block these packets,
    /// rather than responding as required by RFC 4443.
    /// For this reason, ICMPv6-only scans are rarely reliable enough against unknown targets over the Internet.
    /// But for system administrators monitoring an internal network,
    /// this can be a practical and efficient approach.
    pub fn icmpv6_ping(&mut self, targets: &[IcmpPingTarget]) -> Result<HostPings, PistolError> {
        self.init_logger();
        let (ping_targets, dur) = PingTargetWithNetInfo::infer_icmp_multi(
            targets,
            self.send_interval,
            self.timeout,
            self.max_retries,
            self.send_rate,
        )?;
        let mut ret = ping::icmpv6_ping(
            ping_targets,
            self.send_interval,
            &self.if_name,
            self.timeout,
            self.max_retries,
            self.send_rate,
        )?;
        ret.layer2_cost = dur;
        Ok(ret)
    }
    /// TCP ACK Ping.
    /// This ping probe stays away from being similar to a ACK port scan, and to keep the probe stealthy,
    /// we chose to have the user manually provide a port number
    /// that is open on the target machine instead of traversing all ports.
    pub fn tcp_ack_ping(&mut self, targets: &[XxpPingTarget]) -> Result<HostPings, PistolError> {
        self.init_logger();
        let (ping_targets, dur) = PingTargetWithNetInfo::infer_xxp_multi(
            targets,
            self.send_interval,
            self.timeout,
            self.max_retries,
            self.send_rate,
        )?;
        let mut ret = ping::tcp_ack_ping(
            ping_targets,
            self.send_interval,
            &self.if_name,
            self.timeout,
            self.max_retries,
            self.send_rate,
        )?;
        ret.layer2_cost = dur;
        Ok(ret)
    }
    /// The raw version of tcp_ack_ping function.
    /// It sends a TCP ACK packet to the target IP address and port, and waits for a response.
    /// Based on the response received (or lack thereof),
    /// it determines the ping status (Success, Timeout, Unreachable)
    /// and the duration taken for the ping.
    pub fn tcp_ack_ping_raw(
        &mut self,
        dst_addr: IpAddr,
        dst_port: u16,
        src_addr: Option<IpAddr>,
        src_port: Option<u16>,
    ) -> Result<HostPings, PistolError> {
        self.init_logger();
        let (ping_target, dur) = PingTargetWithNetInfo::infer_xxp_single(
            dst_addr,
            vec![dst_port],
            src_addr,
            src_port,
            self.send_interval,
            self.timeout,
        )?;
        let mut ret = ping::tcp_ack_ping(
            vec![ping_target],
            self.send_interval,
            &self.if_name,
            self.timeout,
            self.max_retries,
            self.send_rate,
        )?;
        ret.layer2_cost = dur;
        Ok(ret)
    }
    /// TCP SYN Ping.
    /// This ping probe stays away from being similar to a SYN port scan, and to keep the probe stealthy,
    /// we chose to have the user manually provide a port number
    /// that is open on the target machine instead of traversing all ports.
    pub fn tcp_syn_ping(&mut self, targets: &[XxpPingTarget]) -> Result<HostPings, PistolError> {
        self.init_logger();
        let (ping_targets, dur) = PingTargetWithNetInfo::infer_xxp_multi(
            targets,
            self.send_interval,
            self.timeout,
            self.max_retries,
            self.send_rate,
        )?;
        let mut ret = ping::tcp_syn_ping(
            ping_targets,
            self.send_interval,
            &self.if_name,
            self.timeout,
            self.max_retries,
            self.send_rate,
        )?;
        ret.layer2_cost = dur;
        Ok(ret)
    }
    /// The raw version of tcp_syn_ping function.
    /// It sends a TCP SYN packet to the target IP address and port, and waits for a response.
    /// Based on the response received (or lack thereof),
    /// it determines the ping status (Success, Timeout, Unreachable)
    /// and the duration taken for the ping.
    pub fn tcp_syn_ping_raw(
        &mut self,
        dst_addr: IpAddr,
        dst_port: u16,
        src_addr: Option<IpAddr>,
        src_port: Option<u16>,
    ) -> Result<HostPings, PistolError> {
        self.init_logger();
        let (ping_target, dur) = PingTargetWithNetInfo::infer_xxp_single(
            dst_addr,
            vec![dst_port],
            src_addr,
            src_port,
            self.send_interval,
            self.timeout,
        )?;
        let mut ret = ping::tcp_syn_ping(
            vec![ping_target],
            self.send_interval,
            &self.if_name,
            self.timeout,
            self.max_retries,
            self.send_rate,
        )?;
        ret.layer2_cost = dur;
        Ok(ret)
    }
    /// UDP Ping.
    /// This ping probe stays away from being similar to a UDP port scan, and to keep the probe stealthy,
    /// we chose to have the user manually provide a port number
    /// that is open on the target machine instead of traversing all ports.
    pub fn udp_ping(&mut self, targets: &[XxpPingTarget]) -> Result<HostPings, PistolError> {
        self.init_logger();
        let (ping_targets, dur) = PingTargetWithNetInfo::infer_xxp_multi(
            targets,
            self.send_interval,
            self.timeout,
            self.max_retries,
            self.send_rate,
        )?;
        let mut ret = ping::udp_ping(
            ping_targets,
            self.send_interval,
            &self.if_name,
            self.timeout,
            self.max_retries,
            self.send_rate,
        )?;
        ret.layer2_cost = dur;
        Ok(ret)
    }
    /// The raw version of udp_ping function.
    /// It sends a UDP packet to the target IP address and port, and waits for a response.
    /// Based on the response received (or lack thereof),
    /// it determines the ping status (Success, Timeout, Unreachable)
    /// and the duration taken for the ping.
    pub fn udp_ping_raw(
        &mut self,
        dst_addr: IpAddr,
        dst_port: u16,
        src_addr: Option<IpAddr>,
        src_port: Option<u16>,
    ) -> Result<HostPings, PistolError> {
        self.init_logger();
        let (ping_target, dur) = PingTargetWithNetInfo::infer_xxp_single(
            dst_addr,
            vec![dst_port],
            src_addr,
            src_port,
            self.send_interval,
            self.timeout,
        )?;
        let mut ret = ping::udp_ping(
            vec![ping_target],
            self.send_interval,
            &self.if_name,
            self.timeout,
            self.max_retries,
            self.send_rate,
        )?;
        ret.layer2_cost = dur;
        Ok(ret)
    }
    /* Trace */
    /// ICMP Trace.
    /// Sends ICMP Echo Request packets with incrementally increasing TTL values
    /// to discover the path to the destination.
    /// The recommended timeout value is 5 seconds,
    /// which is consistent with the default value of traceroute.
    pub fn icmp_trace(
        &mut self,
        dst_addr: IpAddr,
        src_addr: Option<IpAddr>,
    ) -> Result<Trace, PistolError> {
        self.init_logger();
        let (trace_target, dur) = TraceTargetWithNetInfo::infer_icmp_single(
            dst_addr,
            src_addr,
            self.send_interval,
            self.timeout,
        )?;
        let mut ret = trace::icmp_trace(trace_target, self.send_interval, self.timeout)?;
        ret.layer2_cost = dur;
        Ok(ret)
    }
    /// TCP SYN Trace.
    /// Sends TCP SYN packets with incrementally increasing TTL values
    /// to discover the path to the destination.
    /// The recommended timeout value is 5 seconds,
    /// which is consistent with the default value of traceroute.
    pub fn syn_trace(
        &mut self,
        dst_addr: IpAddr,
        dst_port: Option<u16>, // default is 80
        src_addr: Option<IpAddr>,
        src_port: Option<u16>,
    ) -> Result<Trace, PistolError> {
        self.init_logger();
        let (trace_target, dur) = TraceTargetWithNetInfo::infer_xxp_single(
            dst_addr,
            dst_port,
            src_addr,
            src_port,
            self.send_interval,
            self.timeout,
        )?;
        let mut ret = trace::syn_trace(trace_target, self.send_interval, self.timeout)?;
        ret.layer2_cost = dur;
        Ok(ret)
    }
    /// UDP Trace.
    /// Sends UDP packets with incrementally increasing TTL values
    /// to discover the path to the destination.
    /// The recommended timeout value is 5 seconds,
    /// which is consistent with the default value of traceroute.
    pub fn udp_trace(
        &mut self,
        dst_addr: IpAddr,
        dst_port: Option<u16>,
        src_addr: Option<IpAddr>,
        src_port: Option<u16>,
    ) -> Result<Trace, PistolError> {
        self.init_logger();
        let (trace_target, dur) = TraceTargetWithNetInfo::infer_xxp_single(
            dst_addr,
            dst_port,
            src_addr,
            src_port,
            self.send_interval,
            self.timeout,
        )?;
        let mut ret = trace::udp_trace(trace_target, self.send_interval, self.timeout)?;
        ret.layer2_cost = dur;
        Ok(ret)
    }
    /* Flood */
    /// Perform an ICMP flood DDoS attack on the specified targets.
    /// An Internet Control Message Protocol (ICMP) flood DDoS attack,
    /// also known as a Ping flood attack,
    /// is a common Denial-of-Service (DoS) attack in
    /// which an attacker max_retries to overwhelm a targeted device with ICMP echo-requests (pings).
    /// Normally, ICMP echo-request and echo-reply messages are used to ping a network device
    /// in order to diagnose the health and connectivity of the device and the connection
    /// between the sender and the device.
    /// By flooding the target with request packets,
    /// the network is forced to respond with an equal number of reply packets.
    /// This causes the target to become inaccessible to normal traffic.
    /// Total number of packets sent = retransmit x threads.
    pub fn icmp_flood(
        &mut self,
        targets: &[IcmpFloodTarget],
        retransmit: usize,
        repeat: usize,
        fake_src: bool,
    ) -> Result<Floods, PistolError> {
        self.init_logger();
        let (flood_targets, dur) = FloodTargetWithNetInfo::infer_icmp_multi(
            targets,
            self.send_interval,
            self.timeout,
            self.max_retries,
            self.send_rate,
        )?;
        let mut ret = flood::icmp_flood(
            flood_targets,
            self.send_interval,
            retransmit,
            repeat,
            fake_src,
        )?;
        ret.layer2_cost = dur;
        Ok(ret)
    }
    /// The raw version of icmp_flood function.
    /// It performs an ICMP flood attack on the specified destination address.
    pub fn icmp_flood_raw(
        &mut self,
        dst_addr: IpAddr,
        src_addr: Option<IpAddr>,
        retransmit: usize,
        repeat: usize,
        fake_src: bool,
    ) -> Result<Floods, PistolError> {
        self.init_logger();
        let (flood_target, dur) = FloodTargetWithNetInfo::infer_icmp_single(
            dst_addr,
            src_addr,
            self.send_interval,
            self.timeout,
        )?;
        let mut ret = flood::icmp_flood(
            vec![flood_target],
            self.send_interval,
            retransmit,
            repeat,
            fake_src,
        )?;
        ret.layer2_cost = dur;
        Ok(ret)
    }
    /// TCP ACK flood, or 'ACK Flood' for short, is a network DDoS attack comprising TCP ACK packets.
    /// The packets will not contain a payload but may have the PSH flag enabled.
    /// In the normal TCP, the ACK packets indicate to the other party
    /// that the data have been received successfully.
    /// ACK packets are very common and can constitute 50% of the entire TCP packets.
    /// The attack will typically affect stateful devices
    /// that must process each packet and that can be overwhelmed.
    /// ACK flood is tricky to mitigate for several reasons.
    /// It can be spoofed the attacker can easily generate a high rate of attacking traffic,
    /// and it is very difficult to distinguish between a Legitimate ACK and an attacking ACK,
    /// as they look the same.
    /// Total number of packets sent = retransmit x threads.
    pub fn tcp_ack_flood(
        &mut self,
        targets: &[XxpFloodTarget],
        retransmit: usize,
        repeat: usize,
        fake_src: bool,
    ) -> Result<Floods, PistolError> {
        self.init_logger();
        let (flood_targets, dur) = FloodTargetWithNetInfo::infer_xxp_multi(
            targets,
            self.send_interval,
            self.timeout,
            self.max_retries,
            self.send_rate,
        )?;
        let mut ret = flood::tcp_ack_flood(
            flood_targets,
            self.send_interval,
            retransmit,
            repeat,
            fake_src,
        )?;
        ret.layer2_cost = dur;
        Ok(ret)
    }
    /// The raw version of tcp_ack_flood function.
    /// It performs a TCP ACK flood attack on the specified destination address and port.
    pub fn tcp_ack_flood_raw(
        &mut self,
        dst_addr: IpAddr,
        dst_port: Option<u16>,
        src_addr: Option<IpAddr>,
        src_port: Option<u16>,
        retransmit: usize,
        repeat: usize,
        fake_src: bool,
    ) -> Result<Floods, PistolError> {
        self.init_logger();
        let (flood_target, dur) = FloodTargetWithNetInfo::infer_xxp_single(
            dst_addr,
            dst_port,
            src_addr,
            src_port,
            self.send_interval,
            self.timeout,
        )?;
        let mut ret = flood::tcp_ack_flood(
            vec![flood_target],
            self.send_interval,
            retransmit,
            repeat,
            fake_src,
        )?;
        ret.layer2_cost = dur;
        Ok(ret)
    }
    /// TCP ACK flood with PSH flag set.
    /// Perform a TCP ACK flood with PSH flag set DDoS attack on the specified targets.
    /// An Internet Control Message Protocol (ICMP) flood DDoS attack,
    /// also known as a Ping flood attack,
    /// is a common Denial-of-Service (DoS) attack in
    /// which an attacker max_retries to overwhelm a targeted device with ICMP echo-requests (pings).
    /// Normally, ICMP echo-request and echo-reply messages are used to ping a network device
    /// in order to diagnose the health and connectivity of the device and the connection
    /// between the sender and the device.
    /// By flooding the target with request packets,
    /// the network is forced to respond with an equal number of reply packets.
    /// This causes the target to become inaccessible to normal traffic.
    /// Total number of packets sent = retransmit x threads.
    pub fn tcp_ack_psh_flood(
        &mut self,
        targets: &[XxpFloodTarget],
        retransmit: usize,
        repeat: usize,
        fake_src: bool,
    ) -> Result<Floods, PistolError> {
        self.init_logger();
        let (flood_targets, dur) = FloodTargetWithNetInfo::infer_xxp_multi(
            targets,
            self.send_interval,
            self.timeout,
            self.max_retries,
            self.send_rate,
        )?;
        let mut ret = flood::tcp_ack_psh_flood(
            flood_targets,
            self.send_interval,
            retransmit,
            repeat,
            fake_src,
        )?;
        ret.layer2_cost = dur;
        Ok(ret)
    }
    /// The raw version of tcp_ack_psh_flood function.
    /// It performs a TCP ACK flood with PSH flag set attack
    /// on the specified destination address and port.
    pub fn tcp_ack_psh_flood_raw(
        &mut self,
        dst_addr: IpAddr,
        dst_port: Option<u16>,
        src_addr: Option<IpAddr>,
        src_port: Option<u16>,
        retransmit: usize,
        repeat: usize,
        fake_src: bool,
    ) -> Result<Floods, PistolError> {
        self.init_logger();
        let (flood_target, dur) = FloodTargetWithNetInfo::infer_xxp_single(
            dst_addr,
            dst_port,
            src_addr,
            src_port,
            self.send_interval,
            self.timeout,
        )?;
        let mut ret = flood::tcp_ack_psh_flood(
            vec![flood_target],
            self.send_interval,
            retransmit,
            repeat,
            fake_src,
        )?;
        ret.layer2_cost = dur;
        Ok(ret)
    }
    /// In a TCP SYN Flood attack, the malicious entity sends a barrage of
    /// SYN requests to a target server but intentionally avoids sending the final ACK.
    /// This leaves the server waiting for a response that never comes,
    /// consuming resources for each of these half-open connections.
    /// Total number of packets sent = retransmit x threads.
    pub fn tcp_syn_flood(
        &mut self,
        targets: &[XxpFloodTarget],
        retransmit: usize,
        repeat: usize,
        fake_src: bool,
    ) -> Result<Floods, PistolError> {
        self.init_logger();
        let (flood_target, dur) = FloodTargetWithNetInfo::infer_xxp_multi(
            targets,
            self.send_interval,
            self.timeout,
            self.max_retries,
            self.send_rate,
        )?;
        let mut ret = flood::tcp_syn_flood(
            flood_target,
            self.send_interval,
            retransmit,
            repeat,
            fake_src,
        )?;
        ret.layer2_cost = dur;
        Ok(ret)
    }
    /// The raw version of tcp_syn_flood function.
    /// It performs a TCP SYN flood attack on the specified destination address and port.
    pub fn tcp_syn_flood_raw(
        &mut self,
        dst_addr: IpAddr,
        dst_port: Option<u16>,
        src_addr: Option<IpAddr>,
        src_port: Option<u16>,
        retransmit: usize,
        repeat: usize,
        fake_src: bool,
    ) -> Result<Floods, PistolError> {
        self.init_logger();
        let (flood_target, dur) = FloodTargetWithNetInfo::infer_xxp_single(
            dst_addr,
            dst_port,
            src_addr,
            src_port,
            self.send_interval,
            self.timeout,
        )?;
        let mut ret = flood::tcp_syn_flood(
            vec![flood_target],
            self.send_interval,
            retransmit,
            repeat,
            fake_src,
        )?;
        ret.layer2_cost = dur;
        Ok(ret)
    }
    /// In a UDP Flood attack,
    /// the attacker sends a massive number of UDP packets to random ports on the target host.
    /// This barrage of packets forces the host to:
    /// Check for applications listening at each port.
    /// Realize that no application is listening at many of these ports.
    /// Respond with an Internet Control Message Protocol (ICMP) Destination Unreachable packet.
    pub fn udp_flood(
        &mut self,
        targets: &[XxpFloodTarget],
        retransmit: usize,
        repeat: usize,
        fake_src: bool,
    ) -> Result<Floods, PistolError> {
        self.init_logger();
        let (flood_targets, dur) = FloodTargetWithNetInfo::infer_xxp_multi(
            targets,
            self.send_interval,
            self.timeout,
            self.max_retries,
            self.send_rate,
        )?;
        let mut ret = flood::udp_flood(
            flood_targets,
            self.send_interval,
            retransmit,
            repeat,
            fake_src,
        )?;
        ret.layer2_cost = dur;
        Ok(ret)
    }
    /// The raw version of udp_flood function.
    /// It performs a UDP flood attack on the specified destination address and port.
    pub fn udp_flood_raw(
        &mut self,
        dst_addr: IpAddr,
        dst_port: Option<u16>,
        src_addr: Option<IpAddr>,
        src_port: Option<u16>,
        retransmit: usize,
        repeat: usize,
        fake_src: bool,
    ) -> Result<Floods, PistolError> {
        self.init_logger();
        let (flood_target, dur) = FloodTargetWithNetInfo::infer_xxp_single(
            dst_addr,
            dst_port,
            src_addr,
            src_port,
            self.send_interval,
            self.timeout,
        )?;
        let mut ret = flood::udp_flood(
            vec![flood_target],
            self.send_interval,
            retransmit,
            repeat,
            fake_src,
        )?;
        ret.layer2_cost = dur;
        Ok(ret)
    }
    /* OS Detect */
    /// Parse Nmap OS database file lines.
    /// This function takes lines from an Nmap OS database file
    /// and parses them into a structured format.
    /// Each entry in the database is represented as an NmapOsDb struct,
    /// which contains information about a specific operating system fingerprint.
    pub fn nmap_os_db_parser(lines: Vec<String>) -> Result<Vec<NmapOsDb>, PistolError> {
        os::dbparser::nmap_os_db_parser(lines)
    }
    /// Detect target machine OS on IPv4 and IPv6.
    /// This function uses a combination of TCP, UDP, and ICMP probes
    /// to gather information about the target system's network stack behavior.
    /// By analyzing the responses to these probes,
    /// it max_retries to identify the operating system running on the target machine.
    pub fn os_detect(
        &mut self,
        targets: &[OsDetectTarget],
        threads: usize,
        top_k: usize,
    ) -> Result<OsDetects, PistolError> {
        self.init_logger();
        let (detect_targets, dur) = OsDetectTargetWithNetInfo::infer_multi(
            targets,
            self.send_interval,
            self.timeout,
            self.max_retries,
            self.send_rate,
        )?;
        let mut ret = os::os_detect(
            detect_targets,
            self.send_interval,
            threads,
            self.timeout,
            self.max_retries,
            top_k,
        )?;
        ret.layer2_cost = dur;
        Ok(ret)
    }
    /// The raw version of os_detect function.
    /// It sends a series of TCP, UDP, and ICMP probes to the target IP address
    /// using the specified open and closed ports.
    /// By analyzing the responses to these probes,
    /// it max_retries to identify the operating system running on the target machine.
    pub fn os_detect_raw(
        &mut self,
        dst_addr: IpAddr,
        dst_open_tcp_port: u16,
        dst_closed_tcp_port: u16,
        dst_closed_udp_port: u16,
        src_addr: Option<IpAddr>,
        top_k: usize,
    ) -> Result<OsDetects, PistolError> {
        self.init_logger();
        let (detect_target, dur) = OsDetectTargetWithNetInfo::infer_single(
            dst_addr,
            dst_open_tcp_port,
            dst_closed_tcp_port,
            dst_closed_udp_port,
            src_addr,
            self.send_interval,
            self.timeout,
        )?;
        let mut ret = os::os_detect(
            vec![detect_target],
            self.send_interval,
            1,
            self.timeout,
            self.max_retries,
            top_k,
        )?;
        ret.layer2_cost = dur;
        Ok(ret)
    }
    /* Service Detect */
    /// Detect target port service.
    /// This function sends various probes to the target ports
    /// to identify the services running on them.
    /// By analyzing the responses to these probes,
    /// it max_retries to determine the service type and version.
    pub fn vs_scan(
        &mut self,
        targets: &[VersionScanTarget],
        threads: usize,
        intensity: usize,
    ) -> Result<PistolVsScans, PistolError> {
        self.init_logger();
        vs::vs_scan(targets, threads, intensity, self.timeout)
    }
    /// The raw version of vs_scan function.
    /// It sends various probes to the target IP address and port
    /// to identify the service running on that port.
    /// By analyzing the responses to these probes,
    /// it max_retries to determine the service type and version.
    pub fn vs_scan_raw(
        &mut self,
        dst_addr: IpAddr,
        dst_port: u16,
        only_null_probe: bool,
        only_tcp_recommended: bool,
        only_udp_recommended: bool,
        intensity: usize,
    ) -> Result<PistolVsScans, PistolError> {
        self.init_logger();
        let vs_target = VersionScanTarget::new(
            dst_addr,
            vec![dst_port],
            only_null_probe,
            only_tcp_recommended,
            only_udp_recommended,
        );

        vs::vs_scan(&[vs_target], 1, intensity, self.timeout)
    }
}

/// Queries the IP address of a domain name and returns.
/// If multiple IP addresses are found, all are returned.
pub fn dns_query(hostname: &str) -> Result<Vec<IpAddr>, PistolError> {
    let ips = lookup_host(hostname)?;
    let mut ret = Vec::new();
    for ip in ips {
        ret.push(ip);
    }
    Ok(ret)
}

pub struct MacScanTarget {
    pub dst_addr: IpAddr,
    pub src_addr: Option<IpAddr>,
    pub origin: Option<String>,
}

impl MacScanTarget {
    pub fn new(dst_addr: IpAddr, src_addr: Option<IpAddr>) -> Self {
        Self {
            dst_addr,
            src_addr,
            origin: None,
        }
    }
    pub fn from_subnet(
        dst_subnet: &str,
        src_addr: Option<IpAddr>,
    ) -> Result<Vec<Self>, PistolError> {
        let ip_pool = Ipv4Pool::from_str(dst_subnet)?;
        let mut targets = Vec::new();

        let last = ip_pool.len();
        for (i, ip) in ip_pool.into_iter().enumerate() {
            if i == 0 || (last > 0 && i == last - 1) {
                continue;
            } else {
                let target = Self {
                    dst_addr: ip.into(),
                    src_addr,
                    origin: Some(dst_subnet.to_string()),
                };
                targets.push(target);
            }
        }
        Ok(targets)
    }
    pub fn from_subnet6(
        dst_subnet: &str,
        src_addr: Option<IpAddr>,
    ) -> Result<Vec<Self>, PistolError> {
        let ip_pool = Ipv6Pool::from_str(dst_subnet)?;
        let mut targets = Vec::new();

        let last = ip_pool.len();
        for (i, ip) in ip_pool.into_iter().enumerate() {
            if i == 0 || (last > 0 && i == last - 1) {
                continue;
            } else {
                let target = Self {
                    dst_addr: ip.into(),
                    src_addr,
                    origin: Some(dst_subnet.to_string()),
                };
                targets.push(target);
            }
        }
        Ok(targets)
    }
    pub fn from_domain(
        dst_domain: &str,
        src_addr: Option<IpAddr>,
    ) -> Result<Vec<Self>, PistolError> {
        let ips = dns_query(dst_domain)?;
        let mut ret = Vec::new();

        for ip in ips {
            if ip.is_ipv4() {
                let target = Self {
                    dst_addr: ip,
                    src_addr,
                    origin: Some(dst_domain.to_string()),
                };
                ret.push(target);
            }
        }
        Ok(ret)
    }
    pub fn from_domain6(
        dst_domain: &str,
        src_addr: Option<IpAddr>,
    ) -> Result<Vec<Self>, PistolError> {
        let ips = dns_query(dst_domain)?;
        let mut ret = Vec::new();

        for ip in ips {
            if ip.is_ipv6() {
                let target = Self {
                    dst_addr: ip,
                    src_addr,
                    origin: Some(dst_domain.to_string()),
                };
                ret.push(target);
            }
        }
        Ok(ret)
    }
}

#[derive(Debug, Clone)]
pub struct PortScanTarget {
    pub dst_addr: IpAddr,
    pub dst_ports: Vec<u16>,
    pub src_addr: Option<IpAddr>,
    pub src_port: Option<u16>,
    pub origin: Option<String>,
}

impl PortScanTarget {
    pub fn new(
        dst_addr: IpAddr,
        dst_ports: Vec<u16>,
        src_addr: Option<IpAddr>,
        src_port: Option<u16>,
    ) -> Self {
        Self {
            dst_addr,
            dst_ports,
            src_addr,
            src_port,
            origin: None,
        }
    }
    /// Only supported the IPv4 target (by default, network address and broadcast address addresses are ignored).
    pub fn from_subnet(
        dst_subnet: &str,
        dst_ports: Vec<u16>,
        src_addr: Option<IpAddr>,
        src_port: Option<u16>,
    ) -> Result<Vec<Self>, PistolError> {
        let ip_pool = Ipv4Pool::from_str(dst_subnet)?;
        let mut targets = Vec::new();

        let last = ip_pool.len();
        for (i, ip) in ip_pool.into_iter().enumerate() {
            if i == 0 || (last > 0 && i == last - 1) {
                continue;
            } else {
                let target = Self {
                    dst_addr: ip.into(),
                    dst_ports: dst_ports.clone(),
                    src_addr,
                    src_port,
                    origin: Some(dst_subnet.to_string()),
                };
                targets.push(target);
            }
        }
        Ok(targets)
    }
    /// Only supported the IPv6 target (by default, network address and broadcast address addresses are ignored).
    pub fn from_subnet6(
        dst_subnet: &str,
        dst_ports: Vec<u16>,
        src_addr: Option<IpAddr>,
        src_port: Option<u16>,
    ) -> Result<Vec<Self>, PistolError> {
        let ip_pool = Ipv6Pool::from_str(dst_subnet)?;
        let mut targets = Vec::new();

        let last = ip_pool.len();
        for (i, ip) in ip_pool.into_iter().enumerate() {
            if i == 0 || (last > 0 && i == last - 1) {
                continue;
            } else {
                let target = Self {
                    dst_addr: ip.into(),
                    dst_ports: dst_ports.clone(),
                    src_addr,
                    src_port,
                    origin: Some(dst_subnet.to_string()),
                };
                targets.push(target);
            }
        }
        Ok(targets)
    }
    /// If possible, convert the domain name to an IPv4 address, otherwise return an error (returns all IPv4 addresses).
    pub fn from_domain(
        dst_domain: &str,
        dst_ports: Vec<u16>,
        src_addr: Option<IpAddr>,
        src_port: Option<u16>,
    ) -> Result<Vec<Self>, PistolError> {
        let ips = dns_query(dst_domain)?;
        let mut ret = Vec::new();

        for ip in ips {
            if ip.is_ipv4() {
                let target = Self {
                    dst_addr: ip,
                    dst_ports: dst_ports.clone(),
                    src_addr,
                    src_port,
                    origin: Some(dst_domain.to_string()),
                };
                ret.push(target);
            }
        }
        Ok(ret)
    }
    /// If possible, convert the domain name to an IPv6 address, otherwise return an error (returns all IPv6 addresses).
    pub fn from_domain6(
        dst_domain: &str,
        dst_ports: Vec<u16>,
        src_addr: Option<IpAddr>,
        src_port: Option<u16>,
    ) -> Result<Vec<Self>, PistolError> {
        let ips = dns_query(dst_domain)?;
        let mut ret = Vec::new();

        for ip in ips {
            if ip.is_ipv6() {
                let target = Self {
                    dst_addr: ip,
                    dst_ports: dst_ports.clone(),
                    src_addr,
                    src_port,
                    origin: Some(dst_domain.to_string()),
                };
                ret.push(target);
            }
        }
        Ok(ret)
    }
}

#[derive(Debug, Clone)]
struct PortScanTargetWithNetInfo {
    pub net_info: NetInfo,
    pub dst_ports: Vec<u16>,
    pub src_port: Option<u16>,
}

impl PortScanTargetWithNetInfo {
    fn infer_multi(
        targets: &[PortScanTarget],
        send_interval: u64,
        timeout: Duration,
        max_retries: usize,
        send_rate: SendRate,
    ) -> Result<(Vec<Self>, Duration), PistolError> {
        let start = Instant::now();
        let mut values = Vec::new();

        let mut infer_targets = Vec::new();
        for t in targets {
            infer_targets.push((t.dst_addr, t.src_addr));
        }

        let nis = infer_net_info_multi(
            &infer_targets,
            send_interval,
            timeout,
            max_retries,
            send_rate,
        )?;

        for t in targets {
            if let Some(n) = nis.get(&t.dst_addr) {
                let p = Self {
                    net_info: n.clone(),
                    dst_ports: t.dst_ports.clone(),
                    src_port: t.src_port,
                };
                values.push(p);
            }
        }
        let cost = start.elapsed();
        Ok((values, cost))
    }
    fn infer_single(
        dst_addr: IpAddr,
        dst_port: u16,
        src_addr: Option<IpAddr>,
        src_port: Option<u16>,
        send_interval: u64,
        timeout: Duration,
    ) -> Result<(Self, Duration), PistolError> {
        let start = Instant::now();
        if let Some(net_info) = infer_net_info(dst_addr, src_addr, send_interval, timeout)? {
            let p = Self {
                net_info,
                dst_ports: vec![dst_port],
                src_port,
            };
            let cost = start.elapsed();
            Ok((p, cost))
        } else {
            Err(PistolError::CanNotFoundNetInfo)
        }
    }
}

#[derive(Debug, Clone)]
pub struct IcmpPingTarget {
    pub dst_addr: IpAddr,
    pub src_addr: Option<IpAddr>,
    pub origin: Option<String>,
}

impl IcmpPingTarget {
    pub fn new(dst_addr: IpAddr, src_addr: Option<IpAddr>) -> Self {
        Self {
            dst_addr,
            src_addr,
            origin: None,
        }
    }
    /// Only supported the IPv4 target (by default, network address and broadcast address addresses are ignored).
    pub fn from_subnet(
        dst_subnet: &str,
        src_addr: Option<IpAddr>,
    ) -> Result<Vec<Self>, PistolError> {
        let ip_pool = Ipv4Pool::from_str(dst_subnet)?;
        let mut targets = Vec::new();

        let last = ip_pool.len();
        for (i, ip) in ip_pool.into_iter().enumerate() {
            if i == 0 || (last > 0 && i == last - 1) {
                continue;
            } else {
                let target = Self {
                    dst_addr: ip.into(),
                    src_addr,
                    origin: Some(dst_subnet.to_string()),
                };
                targets.push(target);
            }
        }
        Ok(targets)
    }
    /// Only supported the IPv6 target (by default, network address and broadcast address addresses are ignored).
    pub fn from_subnet6(
        dst_subnet: &str,
        src_addr: Option<IpAddr>,
    ) -> Result<Vec<Self>, PistolError> {
        let ip_pool = Ipv6Pool::from_str(dst_subnet)?;
        let mut targets = Vec::new();

        let last = ip_pool.len();
        for (i, ip) in ip_pool.into_iter().enumerate() {
            if i == 0 || (last > 0 && i == last - 1) {
                continue;
            } else {
                let target = Self {
                    dst_addr: ip.into(),
                    src_addr,
                    origin: Some(dst_subnet.to_string()),
                };
                targets.push(target);
            }
        }
        Ok(targets)
    }
    // If possible, convert the domain name to an IPv4 address, otherwise return an error (returns all IPv4 addresses).
    pub fn from_domain(
        dst_domain: &str,
        src_addr: Option<IpAddr>,
    ) -> Result<Vec<Self>, PistolError> {
        let ips = dns_query(dst_domain)?;
        let mut ret = Vec::new();

        for ip in ips {
            if ip.is_ipv4() {
                let target = Self {
                    dst_addr: ip,
                    src_addr,
                    origin: Some(dst_domain.to_string()),
                };
                ret.push(target);
            }
        }
        Ok(ret)
    }
    /// If possible, convert the domain name to an IPv6 address, otherwise return an error (returns all IPv6 addresses).
    pub fn from_domain6(
        dst_domain: &str,
        src_addr: Option<IpAddr>,
    ) -> Result<Vec<Self>, PistolError> {
        let ips = dns_query(dst_domain)?;
        let mut ret = Vec::new();

        for ip in ips {
            if ip.is_ipv6() {
                let target = Self {
                    dst_addr: ip,
                    src_addr,
                    origin: Some(dst_domain.to_string()),
                };
                ret.push(target);
            }
        }
        Ok(ret)
    }
}

/// For TCP and UDP ping use.
#[derive(Debug, Clone)]
pub struct XxpPingTarget {
    pub dst_addr: IpAddr,
    pub dst_ports: Vec<u16>,
    pub src_addr: Option<IpAddr>,
    pub src_port: Option<u16>,
    pub origin: Option<String>,
}

impl XxpPingTarget {
    pub fn new(
        dst_addr: IpAddr,
        dst_ports: Vec<u16>,
        src_addr: Option<IpAddr>,
        src_port: Option<u16>,
    ) -> Self {
        Self {
            dst_addr,
            dst_ports,
            src_addr,
            src_port,
            origin: None,
        }
    }
    /// Only supported the IPv4 target (by default, network address and broadcast address addresses are ignored).
    pub fn from_subnet(
        dst_subnet: &str,
        dst_ports: Vec<u16>,
        src_addr: Option<IpAddr>,
        src_port: Option<u16>,
    ) -> Result<Vec<Self>, PistolError> {
        let ip_pool = Ipv4Pool::from_str(dst_subnet)?;
        let mut targets = Vec::new();
        for ip in ip_pool {
            let target = Self {
                dst_addr: IpAddr::V4(ip),
                dst_ports: dst_ports.clone(),
                src_addr,
                src_port,
                origin: Some(dst_subnet.to_string()),
            };
            targets.push(target);
        }
        Ok(targets)
    }
    /// Only supported the IPv6 target (by default, network address and broadcast address addresses are ignored).
    pub fn from_subnet6(
        dst_subnet: &str,
        dst_ports: Vec<u16>,
        src_addr: Option<IpAddr>,
        src_port: Option<u16>,
    ) -> Result<Vec<Self>, PistolError> {
        let ip_pool = Ipv6Pool::from_str(dst_subnet)?;
        let mut targets = Vec::new();
        for ip in ip_pool {
            let target = Self {
                dst_addr: IpAddr::V6(ip),
                dst_ports: dst_ports.clone(),
                src_addr,
                src_port,
                origin: Some(dst_subnet.to_string()),
            };
            targets.push(target);
        }
        Ok(targets)
    }
    /// If possible, convert the domain name to an IPv4 address, otherwise return an error (returns all IPv4 addresses).
    pub fn from_domain(
        dst_domain: &str,
        dst_ports: Vec<u16>,
        src_addr: Option<IpAddr>,
        src_port: Option<u16>,
    ) -> Result<Vec<Self>, PistolError> {
        let ips = dns_query(dst_domain)?;
        let mut ret = Vec::new();

        for ip in ips {
            if ip.is_ipv4() {
                let target = Self {
                    dst_addr: ip,
                    dst_ports: dst_ports.clone(),
                    src_addr,
                    src_port,
                    origin: Some(dst_domain.to_string()),
                };
                ret.push(target);
            }
        }
        Ok(ret)
    }
    /// If possible, convert the domain name to an IPv6 address, otherwise return an error
    pub fn from_domain6(
        dst_domain: &str,
        dst_ports: Vec<u16>,
        src_addr: Option<IpAddr>,
        src_port: Option<u16>,
    ) -> Result<Vec<Self>, PistolError> {
        let ips = dns_query(dst_domain)?;
        let mut ret = Vec::new();

        for ip in ips {
            if ip.is_ipv6() {
                let target = Self {
                    dst_addr: ip,
                    dst_ports: dst_ports.clone(),
                    src_addr,
                    src_port,
                    origin: Some(dst_domain.to_string()),
                };
                ret.push(target);
            }
        }
        Ok(ret)
    }
}

#[derive(Debug, Clone)]
pub(crate) struct PingTargetWithNetInfo {
    pub net_info: NetInfo,
    /// For ICMP ping, the destination port is not used, so it is set to None. For TCP ping, it is used if specified.
    pub dst_ports: Vec<u16>,
    /// For ICMP ping, the source port is not used, so it is set to None. For TCP ping, it is used if specified.
    pub src_port: Option<u16>,
}

impl PingTargetWithNetInfo {
    fn infer_icmp_multi(
        targets: &[IcmpPingTarget],
        send_interval: u64,
        timeout: Duration,
        max_retries: usize,
        send_rate: SendRate,
    ) -> Result<(Vec<Self>, Duration), PistolError> {
        let start = Instant::now();
        let mut values = Vec::new();

        let mut infer_targets = Vec::new();
        for t in targets {
            infer_targets.push((t.dst_addr, t.src_addr));
        }

        let nis = infer_net_info_multi(
            &infer_targets,
            send_interval,
            timeout,
            max_retries,
            send_rate,
        )?;

        for t in targets {
            if let Some(n) = nis.get(&t.dst_addr) {
                let p = Self {
                    net_info: n.clone(),
                    dst_ports: vec![],
                    src_port: None,
                };
                values.push(p);
            }
        }
        let cost = start.elapsed();
        Ok((values, cost))
    }
    fn infer_xxp_multi(
        targets: &[XxpPingTarget],
        send_interval: u64,
        timeout: Duration,
        max_retries: usize,
        send_rate: SendRate,
    ) -> Result<(Vec<Self>, Duration), PistolError> {
        let start = Instant::now();
        let mut values = Vec::new();

        let mut infer_targets = Vec::new();
        for t in targets {
            infer_targets.push((t.dst_addr, t.src_addr));
        }

        let nis = infer_net_info_multi(
            &infer_targets,
            send_interval,
            timeout,
            max_retries,
            send_rate,
        )?;

        for t in targets {
            if let Some(n) = nis.get(&t.dst_addr) {
                let p = Self {
                    net_info: n.clone(),
                    dst_ports: t.dst_ports.clone(),
                    src_port: t.src_port,
                };
                values.push(p);
            }
        }
        let cost = start.elapsed();
        Ok((values, cost))
    }
    fn infer_icmp_single(
        dst_addr: IpAddr,
        src_addr: Option<IpAddr>,
        send_interval: u64,
        timeout: Duration,
    ) -> Result<(Self, Duration), PistolError> {
        let start = Instant::now();
        if let Some(net_info) = infer_net_info(dst_addr, src_addr, send_interval, timeout)? {
            let p = Self {
                net_info,
                dst_ports: vec![],
                src_port: None,
            };
            let cost = start.elapsed();
            Ok((p, cost))
        } else {
            Err(PistolError::CanNotFoundNetInfo)
        }
    }
    fn infer_xxp_single(
        dst_addr: IpAddr,
        dst_ports: Vec<u16>,
        src_addr: Option<IpAddr>,
        src_port: Option<u16>,
        send_interval: u64,
        timeout: Duration,
    ) -> Result<(Self, Duration), PistolError> {
        let start = Instant::now();
        if let Some(net_info) = infer_net_info(dst_addr, src_addr, send_interval, timeout)? {
            let p = Self {
                net_info,
                dst_ports,
                src_port,
            };
            let cost = start.elapsed();
            Ok((p, cost))
        } else {
            Err(PistolError::CanNotFoundNetInfo)
        }
    }
}

#[derive(Debug, Clone)]
pub struct XxpTraceTarget {
    pub dst_addr: IpAddr,
    pub dst_port: Option<u16>,
    pub src_addr: Option<IpAddr>,
    pub src_port: Option<u16>,
    pub origin: Option<String>,
}

impl XxpTraceTarget {
    pub fn new(
        dst_addr: IpAddr,
        dst_port: Option<u16>,
        src_addr: Option<IpAddr>,
        src_port: Option<u16>,
    ) -> Self {
        Self {
            dst_addr,
            dst_port,
            src_addr,
            src_port,
            origin: None,
        }
    }
    pub fn from_subnet(
        dst_subnet: &str,
        dst_port: Option<u16>,
        src_addr: Option<IpAddr>,
        src_port: Option<u16>,
    ) -> Result<Vec<Self>, PistolError> {
        let ip_pool = Ipv4Pool::from_str(dst_subnet)?;
        let mut targets = Vec::new();

        let last = ip_pool.len();
        for (i, ip) in ip_pool.into_iter().enumerate() {
            if i == 0 || (last > 0 && i == last - 1) {
                continue;
            } else {
                let target = Self {
                    dst_addr: ip.into(),
                    dst_port,
                    src_addr,
                    src_port,
                    origin: Some(dst_subnet.to_string()),
                };
                targets.push(target);
            }
        }
        Ok(targets)
    }
    pub fn from_subnet6(
        dst_subnet: &str,
        dst_port: Option<u16>,
        src_addr: Option<IpAddr>,
        src_port: Option<u16>,
    ) -> Result<Vec<Self>, PistolError> {
        let ip_pool = Ipv6Pool::from_str(dst_subnet)?;
        let mut targets = Vec::new();

        let last = ip_pool.len();
        for (i, ip) in ip_pool.into_iter().enumerate() {
            if i == 0 || (last > 0 && i == last - 1) {
                continue;
            } else {
                let target = Self {
                    dst_addr: ip.into(),
                    dst_port,
                    src_addr,
                    src_port,
                    origin: Some(dst_subnet.to_string()),
                };
                targets.push(target);
            }
        }
        Ok(targets)
    }
    pub fn from_domain(
        dst_domain: &str,
        dst_port: Option<u16>,
        src_addr: Option<IpAddr>,
        src_port: Option<u16>,
    ) -> Result<Vec<Self>, PistolError> {
        let ips = dns_query(dst_domain)?;
        let mut ret = Vec::new();

        for ip in ips {
            if ip.is_ipv4() {
                let target = Self {
                    dst_addr: ip,
                    dst_port,
                    src_addr,
                    src_port,
                    origin: Some(dst_domain.to_string()),
                };
                ret.push(target);
            }
        }
        Ok(ret)
    }
    pub fn from_domain6(
        dst_domain: &str,
        dst_port: Option<u16>,
        src_addr: Option<IpAddr>,
        src_port: Option<u16>,
    ) -> Result<Vec<Self>, PistolError> {
        let ips = dns_query(dst_domain)?;
        let mut ret = Vec::new();

        for ip in ips {
            if ip.is_ipv6() {
                let target = Self {
                    dst_addr: ip,
                    dst_port,
                    src_addr,
                    src_port,
                    origin: Some(dst_domain.to_string()),
                };
                ret.push(target);
            }
        }
        Ok(ret)
    }
}

#[derive(Debug, Clone)]
pub struct IcmpTraceTarget {
    pub dst_addr: IpAddr,
    pub src_addr: Option<IpAddr>,
    pub origin: Option<String>,
}

impl IcmpTraceTarget {
    pub fn new(dst_addr: IpAddr, src_addr: Option<IpAddr>) -> Self {
        Self {
            dst_addr,
            src_addr,
            origin: None,
        }
    }
    pub fn from_subnet(
        dst_subnet: &str,
        src_addr: Option<IpAddr>,
    ) -> Result<Vec<Self>, PistolError> {
        let ip_pool = Ipv4Pool::from_str(dst_subnet)?;
        let mut targets = Vec::new();

        let last = ip_pool.len();
        for (i, ip) in ip_pool.into_iter().enumerate() {
            if i == 0 || (last > 0 && i == last - 1) {
                continue;
            } else {
                let target = Self {
                    dst_addr: ip.into(),
                    src_addr,
                    origin: Some(dst_subnet.to_string()),
                };
                targets.push(target);
            }
        }
        Ok(targets)
    }
    pub fn from_subnet6(
        dst_subnet: &str,
        src_addr: Option<IpAddr>,
    ) -> Result<Vec<Self>, PistolError> {
        let ip_pool = Ipv6Pool::from_str(dst_subnet)?;
        let mut targets = Vec::new();

        let last = ip_pool.len();
        for (i, ip) in ip_pool.into_iter().enumerate() {
            if i == 0 || (last > 0 && i == last - 1) {
                continue;
            } else {
                let target = Self {
                    dst_addr: ip.into(),
                    src_addr,
                    origin: Some(dst_subnet.to_string()),
                };
                targets.push(target);
            }
        }
        Ok(targets)
    }
    pub fn from_domain(
        dst_domain: &str,
        src_addr: Option<IpAddr>,
    ) -> Result<Vec<Self>, PistolError> {
        let ips = dns_query(dst_domain)?;
        let mut ret = Vec::new();

        for ip in ips {
            if ip.is_ipv4() {
                let target = Self {
                    dst_addr: ip,
                    src_addr,
                    origin: Some(dst_domain.to_string()),
                };
                ret.push(target);
            }
        }
        Ok(ret)
    }
    pub fn from_domain6(
        dst_domain: &str,
        src_addr: Option<IpAddr>,
    ) -> Result<Vec<Self>, PistolError> {
        let ips = dns_query(dst_domain)?;
        let mut ret = Vec::new();

        for ip in ips {
            if ip.is_ipv6() {
                let target = Self {
                    dst_addr: ip,
                    src_addr,
                    origin: Some(dst_domain.to_string()),
                };
                ret.push(target);
            }
        }
        Ok(ret)
    }
}

#[derive(Debug, Clone)]
pub(crate) struct TraceTargetWithNetInfo {
    pub net_info: NetInfo,
    pub dst_port: Option<u16>,
    pub src_port: Option<u16>,
}

impl TraceTargetWithNetInfo {
    fn infer_xxp_single(
        dst_addr: IpAddr,
        dst_port: Option<u16>,
        src_addr: Option<IpAddr>,
        src_port: Option<u16>,
        send_interval: u64,
        timeout: Duration,
    ) -> Result<(Self, Duration), PistolError> {
        let start = Instant::now();
        if let Some(net_info) = infer_net_info(dst_addr, src_addr, send_interval, timeout)? {
            let p = Self {
                net_info,
                dst_port,
                src_port,
            };
            let cost = start.elapsed();
            Ok((p, cost))
        } else {
            Err(PistolError::CanNotFoundNetInfo)
        }
    }
    fn infer_icmp_single(
        dst_addr: IpAddr,
        src_addr: Option<IpAddr>,
        send_interval: u64,
        timeout: Duration,
    ) -> Result<(Self, Duration), PistolError> {
        let start = Instant::now();
        if let Some(net_info) = infer_net_info(dst_addr, src_addr, send_interval, timeout)? {
            let p = Self {
                net_info,
                dst_port: None,
                src_port: None,
            };
            let cost = start.elapsed();
            Ok((p, cost))
        } else {
            Err(PistolError::CanNotFoundNetInfo)
        }
    }
}

#[derive(Debug, Clone)]
pub struct XxpFloodTarget {
    pub dst_addr: IpAddr,
    pub dst_port: Option<u16>,
    pub src_addr: Option<IpAddr>,
    pub src_port: Option<u16>,
    pub origin: Option<String>,
}

impl XxpFloodTarget {
    pub fn new(
        dst_addr: IpAddr,
        dst_port: Option<u16>,
        src_addr: Option<IpAddr>,
        src_port: Option<u16>,
    ) -> Self {
        Self {
            dst_addr,
            dst_port,
            src_addr,
            src_port,
            origin: None,
        }
    }
    pub fn from_subnet(
        dst_subnet: &str,
        dst_port: Option<u16>,
        src_addr: Option<IpAddr>,
        src_port: Option<u16>,
    ) -> Result<Vec<Self>, PistolError> {
        let ip_pool = Ipv4Pool::from_str(dst_subnet)?;
        let mut targets = Vec::new();

        let last = ip_pool.len();
        for (i, ip) in ip_pool.into_iter().enumerate() {
            if i == 0 || (last > 0 && i == last - 1) {
                continue;
            } else {
                let target = Self {
                    dst_addr: ip.into(),
                    dst_port,
                    src_addr,
                    src_port,
                    origin: Some(dst_subnet.to_string()),
                };
                targets.push(target);
            }
        }
        Ok(targets)
    }
    pub fn from_subnet6(
        dst_subnet: &str,
        dst_port: Option<u16>,
        src_addr: Option<IpAddr>,
        src_port: Option<u16>,
    ) -> Result<Vec<Self>, PistolError> {
        let ip_pool = Ipv6Pool::from_str(dst_subnet)?;
        let mut targets = Vec::new();

        let last = ip_pool.len();
        for (i, ip) in ip_pool.into_iter().enumerate() {
            if i == 0 || (last > 0 && i == last - 1) {
                continue;
            } else {
                let target = Self {
                    dst_addr: ip.into(),
                    dst_port,
                    src_addr,
                    src_port,
                    origin: Some(dst_subnet.to_string()),
                };
                targets.push(target);
            }
        }
        Ok(targets)
    }
    pub fn from_domain(
        dst_domain: &str,
        dst_port: Option<u16>,
        src_addr: Option<IpAddr>,
        src_port: Option<u16>,
    ) -> Result<Vec<Self>, PistolError> {
        let ips = dns_query(dst_domain)?;
        let mut ret = Vec::new();

        for ip in ips {
            if ip.is_ipv4() {
                let target = Self {
                    dst_addr: ip,
                    dst_port,
                    src_addr,
                    src_port,
                    origin: Some(dst_domain.to_string()),
                };
                ret.push(target);
            }
        }
        Ok(ret)
    }
    pub fn from_domain6(
        dst_domain: &str,
        dst_port: Option<u16>,
        src_addr: Option<IpAddr>,
        src_port: Option<u16>,
    ) -> Result<Vec<Self>, PistolError> {
        let ips = dns_query(dst_domain)?;
        let mut ret = Vec::new();

        for ip in ips {
            if ip.is_ipv6() {
                let target = Self {
                    dst_addr: ip,
                    dst_port,
                    src_addr,
                    src_port,
                    origin: Some(dst_domain.to_string()),
                };
                ret.push(target);
            }
        }
        Ok(ret)
    }
}

#[derive(Debug, Clone)]
pub struct IcmpFloodTarget {
    pub dst_addr: IpAddr,
    pub src_addr: Option<IpAddr>,
    pub origin: Option<String>,
}

impl IcmpFloodTarget {
    pub fn new(dst_addr: IpAddr, src_addr: Option<IpAddr>) -> Self {
        Self {
            dst_addr,
            src_addr,
            origin: None,
        }
    }
    pub fn from_subnet(
        dst_subnet: &str,
        src_addr: Option<IpAddr>,
    ) -> Result<Vec<Self>, PistolError> {
        let ip_pool = Ipv4Pool::from_str(dst_subnet)?;
        let mut targets = Vec::new();

        let last = ip_pool.len();
        for (i, ip) in ip_pool.into_iter().enumerate() {
            if i == 0 || (last > 0 && i == last - 1) {
                continue;
            } else {
                let target = Self {
                    dst_addr: ip.into(),
                    src_addr,
                    origin: Some(dst_subnet.to_string()),
                };
                targets.push(target);
            }
        }
        Ok(targets)
    }
    pub fn from_subnet6(
        dst_subnet: &str,
        src_addr: Option<IpAddr>,
    ) -> Result<Vec<Self>, PistolError> {
        let ip_pool = Ipv6Pool::from_str(dst_subnet)?;
        let mut targets = Vec::new();

        let last = ip_pool.len();
        for (i, ip) in ip_pool.into_iter().enumerate() {
            if i == 0 || (last > 0 && i == last - 1) {
                continue;
            } else {
                let target = Self {
                    dst_addr: ip.into(),
                    src_addr,
                    origin: Some(dst_subnet.to_string()),
                };
                targets.push(target);
            }
        }
        Ok(targets)
    }
    pub fn from_domain(
        dst_domain: &str,
        src_addr: Option<IpAddr>,
    ) -> Result<Vec<Self>, PistolError> {
        let ips = dns_query(dst_domain)?;
        let mut ret = Vec::new();

        for ip in ips {
            if ip.is_ipv4() {
                let target = Self {
                    dst_addr: ip,
                    src_addr,
                    origin: Some(dst_domain.to_string()),
                };
                ret.push(target);
            }
        }
        Ok(ret)
    }
    pub fn from_domain6(
        dst_domain: &str,
        src_addr: Option<IpAddr>,
    ) -> Result<Vec<Self>, PistolError> {
        let ips = dns_query(dst_domain)?;
        let mut ret = Vec::new();

        for ip in ips {
            if ip.is_ipv6() {
                let target = Self {
                    dst_addr: ip,
                    src_addr,
                    origin: Some(dst_domain.to_string()),
                };
                ret.push(target);
            }
        }
        Ok(ret)
    }
}

#[derive(Debug, Clone)]
pub(crate) struct FloodTargetWithNetInfo {
    pub net_info: NetInfo,
    pub dst_port: Option<u16>,
    pub src_port: Option<u16>,
}

impl FloodTargetWithNetInfo {
    fn infer_xxp_multi(
        targets: &[XxpFloodTarget],
        send_interval: u64,
        timeout: Duration,
        max_retries: usize,
        send_rate: SendRate,
    ) -> Result<(Vec<Self>, Duration), PistolError> {
        let start = Instant::now();
        let mut values = Vec::new();

        let mut infer_targets = Vec::new();
        for t in targets {
            infer_targets.push((t.dst_addr, t.src_addr));
        }

        let nis = infer_net_info_multi(
            &infer_targets,
            send_interval,
            timeout,
            max_retries,
            send_rate,
        )?;

        for t in targets {
            if let Some(n) = nis.get(&t.dst_addr) {
                let p = Self {
                    net_info: n.clone(),
                    dst_port: t.dst_port,
                    src_port: t.src_port,
                };
                values.push(p);
            }
        }
        let cost = start.elapsed();
        Ok((values, cost))
    }
    fn infer_icmp_multi(
        targets: &[IcmpFloodTarget],
        send_interval: u64,
        timeout: Duration,
        max_retries: usize,
        send_rate: SendRate,
    ) -> Result<(Vec<Self>, Duration), PistolError> {
        let start = Instant::now();
        let mut values = Vec::new();

        let mut infer_targets = Vec::new();
        for t in targets {
            infer_targets.push((t.dst_addr, t.src_addr));
        }

        let nis = infer_net_info_multi(
            &infer_targets,
            send_interval,
            timeout,
            max_retries,
            send_rate,
        )?;

        for t in targets {
            if let Some(n) = nis.get(&t.dst_addr) {
                let p = Self {
                    net_info: n.clone(),
                    dst_port: None,
                    src_port: None,
                };
                values.push(p);
            }
        }
        let cost = start.elapsed();
        Ok((values, cost))
    }
    fn infer_xxp_single(
        dst_addr: IpAddr,
        dst_port: Option<u16>,
        src_addr: Option<IpAddr>,
        src_port: Option<u16>,
        send_interval: u64,
        timeout: Duration,
    ) -> Result<(Self, Duration), PistolError> {
        let start = Instant::now();
        if let Some(net_info) = infer_net_info(dst_addr, src_addr, send_interval, timeout)? {
            let p = Self {
                net_info,
                dst_port,
                src_port,
            };
            let cost = start.elapsed();
            Ok((p, cost))
        } else {
            Err(PistolError::CanNotFoundNetInfo)
        }
    }
    fn infer_icmp_single(
        dst_addr: IpAddr,
        src_addr: Option<IpAddr>,
        send_interval: u64,
        timeout: Duration,
    ) -> Result<(Self, Duration), PistolError> {
        let start = Instant::now();
        if let Some(net_info) = infer_net_info(dst_addr, src_addr, send_interval, timeout)? {
            let p = Self {
                net_info,
                dst_port: None,
                src_port: None,
            };
            let cost = start.elapsed();
            Ok((p, cost))
        } else {
            Err(PistolError::CanNotFoundNetInfo)
        }
    }
}

#[derive(Debug, Clone)]
pub struct OsDetectTarget {
    pub dst_addr: IpAddr,
    pub dst_open_tcp_port: u16,
    pub dst_closed_tcp_port: u16,
    pub dst_closed_udp_port: u16,
}

impl OsDetectTarget {
    pub fn new(
        dst_addr: IpAddr,
        dst_open_tcp_port: u16,
        dst_closed_tcp_port: u16,
        dst_closed_udp_port: u16,
    ) -> Self {
        Self {
            dst_addr,
            dst_open_tcp_port,
            dst_closed_tcp_port,
            dst_closed_udp_port,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct OsDetectTargetWithNetInfo {
    pub net_info: NetInfo,
    pub dst_open_tcp_port: u16,
    pub dst_closed_tcp_port: u16,
    pub dst_closed_udp_port: u16,
}

impl OsDetectTargetWithNetInfo {
    fn infer_multi(
        targets: &[OsDetectTarget],
        send_interval: u64,
        timeout: Duration,
        max_retries: usize,
        send_rate: SendRate,
    ) -> Result<(Vec<Self>, Duration), PistolError> {
        let start = Instant::now();
        let mut values = Vec::new();

        let mut infer_targets = Vec::new();
        for t in targets {
            infer_targets.push((t.dst_addr, None));
        }

        let nis = infer_net_info_multi(
            &infer_targets,
            send_interval,
            timeout,
            max_retries,
            send_rate,
        )?;

        for t in targets {
            if let Some(n) = nis.get(&t.dst_addr) {
                let p = Self {
                    net_info: n.clone(),
                    dst_open_tcp_port: t.dst_open_tcp_port,
                    dst_closed_tcp_port: t.dst_closed_tcp_port,
                    dst_closed_udp_port: t.dst_closed_udp_port,
                };
                values.push(p);
            }
        }
        let cost = start.elapsed();
        Ok((values, cost))
    }
    fn infer_single(
        dst_addr: IpAddr,
        dst_open_tcp_port: u16,
        dst_closed_tcp_port: u16,
        dst_closed_udp_port: u16,
        src_addr: Option<IpAddr>,
        send_interval: u64,
        timeout: Duration,
    ) -> Result<(Self, Duration), PistolError> {
        let start = Instant::now();
        if let Some(net_info) = infer_net_info(dst_addr, src_addr, send_interval, timeout)? {
            let p = Self {
                net_info,
                dst_open_tcp_port,
                dst_closed_tcp_port,
                dst_closed_udp_port,
            };
            let cost = start.elapsed();
            Ok((p, cost))
        } else {
            Err(PistolError::CanNotFoundNetInfo)
        }
    }
}

#[derive(Debug, Clone)]
pub struct VersionScanTarget {
    pub dst_addr: IpAddr,
    pub dst_ports: Vec<u16>,
    pub origin: Option<String>,
    pub only_null_probe: bool,
    pub only_tcp_recommended: bool,
    pub only_udp_recommended: bool,
}

impl VersionScanTarget {
    pub fn new(
        dst_addr: IpAddr,
        dst_ports: Vec<u16>,
        only_null_probe: bool,
        only_tcp_recommended: bool,
        only_udp_recommended: bool,
    ) -> Self {
        Self {
            dst_addr,
            dst_ports,
            origin: None,
            only_null_probe,
            only_tcp_recommended,
            only_udp_recommended,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread::sleep;
    use subnetwork::CrossIpv4Pool;
    #[test]
    fn test_net_info_detect() {
        let targets = IcmpPingTarget::from_subnet("192.168.5.0/24", None).unwrap();
        let send_interval = 8_000;
        // let send_interval = 800_000;
        let timeout = Duration::from_millis(50);
        let max_retries = 2;
        let send_rate = SendRate::Medium;
        let (ping_targets, cost) = PingTargetWithNetInfo::infer_icmp_multi(
            &targets,
            send_interval,
            timeout,
            max_retries,
            send_rate,
        )
        .unwrap();
        println!(
            "ping_targets len: {}, cost: {:.2}s",
            ping_targets.len(),
            cost.as_secs_f32()
        );

        sleep(Duration::from_secs(3));

        for pt in ping_targets {
            println!("ping target: {:?}", pt);
        }
    }
    #[test]
    fn test_dns_query() {
        let hostname = "ipv6.sjtu.edu.cn";
        let ret = dns_query(hostname).unwrap();
        println!("{:?}", ret);
    }
    /// for parsing nmap --top-ports output
    fn simple_top_ports_parser(ports_str: &str) -> Result<Vec<u16>, PistolError> {
        let mut ret = Vec::new();
        let ports_str_split: Vec<&str> = ports_str.split(",").collect();
        for p in ports_str_split {
            if p.contains("-") {
                let p_split: Vec<&str> = p.split("-").collect();
                if p_split.len() == 2 {
                    let start: u16 = p_split[0].parse()?;
                    let end: u16 = p_split[1].parse()?;
                    if start < end {
                        for v in start..=end {
                            ret.push(v);
                        }
                    } else {
                        panic!("start({start}) > end({end})");
                    }
                } else {
                    panic!("p_split.len() not enough: {}", p_split.len());
                }
            } else {
                let v: u16 = p.parse()?;
                ret.push(v);
            }
        }
        Ok(ret)
    }
    #[test]
    fn test_top_ports() {
        // command: nmap -oX - --top-ports 100 x
        let top_100_ports_str = "7,9,13,21-23,25-26,37,53,79-81,88,106,110-111,113,119,135,139,143-144,179,199,389,427,443-445,465,513-515,543-544,548,554,587,631,646,873,990,993,995,1025-1029,1110,1433,1720,1723,1755,1900,2000-2001,2049,2121,2717,3000,3128,3306,3389,3986,4899,5000,5009,5051,5060,5101,5190,5357,5432,5631,5666,5800,5900,6000-6001,6646,7070,8000,8008-8009,8080-8081,8443,8888,9100,9999-10000,32768,49152-49157";
        let top_100_ports = match simple_top_ports_parser(top_100_ports_str) {
            Ok(t) => t,
            Err(e) => panic!("top_100_ports parser error: {e}"),
        };
        println!("{}", top_100_ports.len());
        // println!("{:?}", top_100_ports);

        // command: nmap -oX - --top-ports 1000 x
        let top_1000_ports_str = "1,3-4,6-7,9,13,17,19-26,30,32-33,37,42-43,49,53,70,79-85,88-90,99-100,106,109-111,113,119,125,135,139,143-144,146,161,163,179,199,211-212,222,254-256,259,264,280,301,306,311,340,366,389,406-407,416-417,425,427,443-445,458,464-465,481,497,500,512-515,524,541,543-545,548,554-555,563,587,593,616-617,625,631,636,646,648,666-668,683,687,691,700,705,711,714,720,722,726,749,765,777,783,787,800-801,808,843,873,880,888,898,900-903,911-912,981,987,990,992-993,995,999-1002,1007,1009-1011,1021-1100,1102,1104-1108,1110-1114,1117,1119,1121-1124,1126,1130-1132,1137-1138,1141,1145,1147-1149,1151-1152,1154,1163-1166,1169,1174-1175,1183,1185-1187,1192,1198-1199,1201,1213,1216-1218,1233-1234,1236,1244,1247-1248,1259,1271-1272,1277,1287,1296,1300-1301,1309-1311,1322,1328,1334,1352,1417,1433-1434,1443,1455,1461,1494,1500-1501,1503,1521,1524,1533,1556,1580,1583,1594,1600,1641,1658,1666,1687-1688,1700,1717-1721,1723,1755,1761,1782-1783,1801,1805,1812,1839-1840,1862-1864,1875,1900,1914,1935,1947,1971-1972,1974,1984,1998-2010,2013,2020-2022,2030,2033-2035,2038,2040-2043,2045-2049,2065,2068,2099-2100,2103,2105-2107,2111,2119,2121,2126,2135,2144,2160-2161,2170,2179,2190-2191,2196,2200,2222,2251,2260,2288,2301,2323,2366,2381-2383,2393-2394,2399,2401,2492,2500,2522,2525,2557,2601-2602,2604-2605,2607-2608,2638,2701-2702,2710,2717-2718,2725,2800,2809,2811,2869,2875,2909-2910,2920,2967-2968,2998,3000-3001,3003,3005-3007,3011,3013,3017,3030-3031,3052,3071,3077,3128,3168,3211,3221,3260-3261,3268-3269,3283,3300-3301,3306,3322-3325,3333,3351,3367,3369-3372,3389-3390,3404,3476,3493,3517,3527,3546,3551,3580,3659,3689-3690,3703,3737,3766,3784,3800-3801,3809,3814,3826-3828,3851,3869,3871,3878,3880,3889,3905,3914,3918,3920,3945,3971,3986,3995,3998,4000-4006,4045,4111,4125-4126,4129,4224,4242,4279,4321,4343,4443-4446,4449,4550,4567,4662,4848,4899-4900,4998,5000-5004,5009,5030,5033,5050-5051,5054,5060-5061,5080,5087,5100-5102,5120,5190,5200,5214,5221-5222,5225-5226,5269,5280,5298,5357,5405,5414,5431-5432,5440,5500,5510,5544,5550,5555,5560,5566,5631,5633,5666,5678-5679,5718,5730,5800-5802,5810-5811,5815,5822,5825,5850,5859,5862,5877,5900-5904,5906-5907,5910-5911,5915,5922,5925,5950,5952,5959-5963,5987-5989,5998-6007,6009,6025,6059,6100-6101,6106,6112,6123,6129,6156,6346,6389,6502,6510,6543,6547,6565-6567,6580,6646,6666-6669,6689,6692,6699,6779,6788-6789,6792,6839,6881,6901,6969,7000-7002,7004,7007,7019,7025,7070,7100,7103,7106,7200-7201,7402,7435,7443,7496,7512,7625,7627,7676,7741,7777-7778,7800,7911,7920-7921,7937-7938,7999-8002,8007-8011,8021-8022,8031,8042,8045,8080-8090,8093,8099-8100,8180-8181,8192-8194,8200,8222,8254,8290-8292,8300,8333,8383,8400,8402,8443,8500,8600,8649,8651-8652,8654,8701,8800,8873,8888,8899,8994,9000-9003,9009-9011,9040,9050,9071,9080-9081,9090-9091,9099-9103,9110-9111,9200,9207,9220,9290,9415,9418,9485,9500,9502-9503,9535,9575,9593-9595,9618,9666,9876-9878,9898,9900,9917,9929,9943-9944,9968,9998-10004,10009-10010,10012,10024-10025,10082,10180,10215,10243,10566,10616-10617,10621,10626,10628-10629,10778,11110-11111,11967,12000,12174,12265,12345,13456,13722,13782-13783,14000,14238,14441-14442,15000,15002-15004,15660,15742,16000-16001,16012,16016,16018,16080,16113,16992-16993,17877,17988,18040,18101,18988,19101,19283,19315,19350,19780,19801,19842,20000,20005,20031,20221-20222,20828,21571,22939,23502,24444,24800,25734-25735,26214,27000,27352-27353,27355-27356,27715,28201,30000,30718,30951,31038,31337,32768-32785,33354,33899,34571-34573,35500,38292,40193,40911,41511,42510,44176,44442-44443,44501,45100,48080,49152-49161,49163,49165,49167,49175-49176,49400,49999-50003,50006,50300,50389,50500,50636,50800,51103,51493,52673,52822,52848,52869,54045,54328,55055-55056,55555,55600,56737-56738,57294,57797,58080,60020,60443,61532,61900,62078,63331,64623,64680,65000,65129,65389";
        let top_1000_ports = match simple_top_ports_parser(top_1000_ports_str) {
            Ok(t) => t,
            Err(e) => panic!("top_1000_ports parser error: {e}"),
        };
        println!("{}", top_1000_ports.len());
        // println!("{:?}", top_1000_ports);

        // command: nmap -sT --top-ports 100 -v -oG -
        let top_100_tcp_ports_str = "7,9,13,21-23,25-26,37,53,79-81,88,106,110-111,113,119,135,139,143-144,179,199,389,427,443-445,465,513-515,543-544,548,554,587,631,646,873,990,993,995,1025-1029,1110,1433,1720,1723,1755,1900,2000-2001,2049,2121,2717,3000,3128,3306,3389,3986,4899,5000,5009,5051,5060,5101,5190,5357,5432,5631,5666,5800,5900,6000-6001,6646,7070,8000,8008-8009,8080-8081,8443,8888,9100,9999-10000,32768,49152-49157";
        let top_100_tcp_ports = match simple_top_ports_parser(top_100_tcp_ports_str) {
            Ok(t) => t,
            Err(e) => panic!("top_1000_tcp_ports parser error: {e}"),
        };
        println!("{}", top_100_tcp_ports.len());
        // println!("{:?}", top_100_tcp_ports);

        // command: nmap -sT --top-ports 1000 -v -oG -
        let top_1000_tcp_ports_str = "1,3-4,6-7,9,13,17,19-26,30,32-33,37,42-43,49,53,70,79-85,88-90,99-100,106,109-111,113,119,125,135,139,143-144,146,161,163,179,199,211-212,222,254-256,259,264,280,301,306,311,340,366,389,406-407,416-417,425,427,443-445,458,464-465,481,497,500,512-515,524,541,543-545,548,554-555,563,587,593,616-617,625,631,636,646,648,666-668,683,687,691,700,705,711,714,720,722,726,749,765,777,783,787,800-801,808,843,873,880,888,898,900-903,911-912,981,987,990,992-993,995,999-1002,1007,1009-1011,1021-1100,1102,1104-1108,1110-1114,1117,1119,1121-1124,1126,1130-1132,1137-1138,1141,1145,1147-1149,1151-1152,1154,1163-1166,1169,1174-1175,1183,1185-1187,1192,1198-1199,1201,1213,1216-1218,1233-1234,1236,1244,1247-1248,1259,1271-1272,1277,1287,1296,1300-1301,1309-1311,1322,1328,1334,1352,1417,1433-1434,1443,1455,1461,1494,1500-1501,1503,1521,1524,1533,1556,1580,1583,1594,1600,1641,1658,1666,1687-1688,1700,1717-1721,1723,1755,1761,1782-1783,1801,1805,1812,1839-1840,1862-1864,1875,1900,1914,1935,1947,1971-1972,1974,1984,1998-2010,2013,2020-2022,2030,2033-2035,2038,2040-2043,2045-2049,2065,2068,2099-2100,2103,2105-2107,2111,2119,2121,2126,2135,2144,2160-2161,2170,2179,2190-2191,2196,2200,2222,2251,2260,2288,2301,2323,2366,2381-2383,2393-2394,2399,2401,2492,2500,2522,2525,2557,2601-2602,2604-2605,2607-2608,2638,2701-2702,2710,2717-2718,2725,2800,2809,2811,2869,2875,2909-2910,2920,2967-2968,2998,3000-3001,3003,3005-3007,3011,3013,3017,3030-3031,3052,3071,3077,3128,3168,3211,3221,3260-3261,3268-3269,3283,3300-3301,3306,3322-3325,3333,3351,3367,3369-3372,3389-3390,3404,3476,3493,3517,3527,3546,3551,3580,3659,3689-3690,3703,3737,3766,3784,3800-3801,3809,3814,3826-3828,3851,3869,3871,3878,3880,3889,3905,3914,3918,3920,3945,3971,3986,3995,3998,4000-4006,4045,4111,4125-4126,4129,4224,4242,4279,4321,4343,4443-4446,4449,4550,4567,4662,4848,4899-4900,4998,5000-5004,5009,5030,5033,5050-5051,5054,5060-5061,5080,5087,5100-5102,5120,5190,5200,5214,5221-5222,5225-5226,5269,5280,5298,5357,5405,5414,5431-5432,5440,5500,5510,5544,5550,5555,5560,5566,5631,5633,5666,5678-5679,5718,5730,5800-5802,5810-5811,5815,5822,5825,5850,5859,5862,5877,5900-5904,5906-5907,5910-5911,5915,5922,5925,5950,5952,5959-5963,5987-5989,5998-6007,6009,6025,6059,6100-6101,6106,6112,6123,6129,6156,6346,6389,6502,6510,6543,6547,6565-6567,6580,6646,6666-6669,6689,6692,6699,6779,6788-6789,6792,6839,6881,6901,6969,7000-7002,7004,7007,7019,7025,7070,7100,7103,7106,7200-7201,7402,7435,7443,7496,7512,7625,7627,7676,7741,7777-7778,7800,7911,7920-7921,7937-7938,7999-8002,8007-8011,8021-8022,8031,8042,8045,8080-8090,8093,8099-8100,8180-8181,8192-8194,8200,8222,8254,8290-8292,8300,8333,8383,8400,8402,8443,8500,8600,8649,8651-8652,8654,8701,8800,8873,8888,8899,8994,9000-9003,9009-9011,9040,9050,9071,9080-9081,9090-9091,9099-9103,9110-9111,9200,9207,9220,9290,9415,9418,9485,9500,9502-9503,9535,9575,9593-9595,9618,9666,9876-9878,9898,9900,9917,9929,9943-9944,9968,9998-10004,10009-10010,10012,10024-10025,10082,10180,10215,10243,10566,10616-10617,10621,10626,10628-10629,10778,11110-11111,11967,12000,12174,12265,12345,13456,13722,13782-13783,14000,14238,14441-14442,15000,15002-15004,15660,15742,16000-16001,16012,16016,16018,16080,16113,16992-16993,17877,17988,18040,18101,18988,19101,19283,19315,19350,19780,19801,19842,20000,20005,20031,20221-20222,20828,21571,22939,23502,24444,24800,25734-25735,26214,27000,27352-27353,27355-27356,27715,28201,30000,30718,30951,31038,31337,32768-32785,33354,33899,34571-34573,35500,38292,40193,40911,41511,42510,44176,44442-44443,44501,45100,48080,49152-49161,49163,49165,49167,49175-49176,49400,49999-50003,50006,50300,50389,50500,50636,50800,51103,51493,52673,52822,52848,52869,54045,54328,55055-55056,55555,55600,56737-56738,57294,57797,58080,60020,60443,61532,61900,62078,63331,64623,64680,65000,65129,65389";
        let top_1000_tcp_ports = match simple_top_ports_parser(top_1000_tcp_ports_str) {
            Ok(t) => t,
            Err(e) => panic!("top_1000_tcp_ports parser error: {e}"),
        };
        println!("{}", top_1000_tcp_ports.len());
        // println!("{:?}", top_1000_tcp_ports);

        // command: nmap -sU --top-ports 100 -v -oG -
        let top_100_udp_ports_str = "7,9,17,19,49,53,67-69,80,88,111,120,123,135-139,158,161-162,177,427,443,445,497,500,514-515,518,520,593,623,626,631,996-999,1022-1023,1025-1030,1433-1434,1645-1646,1701,1718-1719,1812-1813,1900,2000,2048-2049,2222-2223,3283,3456,3703,4444,4500,5000,5060,5353,5632,9200,10000,17185,20031,30718,31337,32768-32769,32771,32815,33281,49152-49154,49156,49181-49182,49185-49186,49188,49190-49194,49200-49201,65024";
        let top_100_udp_ports = match simple_top_ports_parser(top_100_udp_ports_str) {
            Ok(t) => t,
            Err(e) => panic!("top_1000_udp_ports parser error: {e}"),
        };
        println!("{}", top_100_udp_ports.len());
        // println!("{:?}", top_100_tcp_ports);

        // command: nmap -sU --top-ports 1000 -v -oG -
        let top_1000_udp_ports_str = "2-3,7,9,13,17,19-23,37-38,42,49,53,67-69,80,88,111-113,120,123,135-139,158,161-162,177,192,199,207,217,363,389,402,407,427,434,443,445,464,497,500,502,512-515,517-518,520,539,559,593,623,626,631,639,643,657,664,682-689,764,767,772-776,780-782,786,789,800,814,826,829,838,902-903,944,959,965,983,989-990,996-1001,1007-1008,1012-1014,1019-1051,1053-1060,1064-1070,1072,1080-1081,1087-1088,1090,1100-1101,1105,1124,1200,1214,1234,1346,1419,1433-1434,1455,1457,1484-1485,1524,1645-1646,1701,1718-1719,1761,1782,1804,1812-1813,1885-1886,1900-1901,1993,2000,2002,2048-2049,2051,2148,2160-2161,2222-2223,2343,2345,2362,2967,3052,3130,3283,3296,3343,3389,3401,3456-3457,3659,3664,3702-3703,4000,4008,4045,4444,4500,4666,4672,5000-5003,5010,5050,5060,5093,5351,5353,5355,5500,5555,5632,6000-6002,6004,6050,6346-6347,6970-6971,7000,7938,8000-8001,8010,8181,8193,8900,9000-9001,9020,9103,9199-9200,9370,9876-9877,9950,10000,10080,11487,16086,16402,16420,16430,16433,16449,16498,16503,16545,16548,16573,16674,16680,16697,16700,16708,16711,16739,16766,16779,16786,16816,16829,16832,16838-16839,16862,16896,16912,16918-16919,16938-16939,16947-16948,16970,16972,16974,17006,17018,17077,17091,17101,17146,17184-17185,17205,17207,17219,17236-17237,17282,17302,17321,17331-17332,17338,17359,17417,17423-17424,17455,17459,17468,17487,17490,17494,17505,17533,17549,17573,17580,17585,17592,17605,17615-17616,17629,17638,17663,17673-17674,17683,17726,17754,17762,17787,17814,17823-17824,17836,17845,17888,17939,17946,17989,18004,18081,18113,18134,18156,18228,18234,18250,18255,18258,18319,18331,18360,18373,18449,18485,18543,18582,18605,18617,18666,18669,18676,18683,18807,18818,18821,18830,18832,18835,18869,18883,18888,18958,18980,18985,18987,18991,18994,18996,19017,19022,19039,19047,19075,19096,19120,19130,19140-19141,19154,19161,19165,19181,19193,19197,19222,19227,19273,19283,19294,19315,19322,19332,19374,19415,19482,19489,19500,19503-19504,19541,19600,19605,19616,19624-19625,19632,19639,19647,19650,19660,19662-19663,19682-19683,19687,19695,19707,19717-19719,19722,19728,19789,19792,19933,19935-19936,19956,19995,19998,20003-20004,20019,20031,20082,20117,20120,20126,20129,20146,20154,20164,20206,20217,20249,20262,20279,20288,20309,20313,20326,20359-20360,20366,20380,20389,20409,20411,20423-20425,20445,20449,20464-20465,20518,20522,20525,20540,20560,20665,20678-20679,20710,20717,20742,20752,20762,20791,20817,20842,20848,20851,20865,20872,20876,20884,20919,21000,21016,21060,21083,21104,21111,21131,21167,21186,21206-21207,21212,21247,21261,21282,21298,21303,21318,21320,21333,21344,21354,21358,21360,21364,21366,21383,21405,21454,21468,21476,21514,21524-21525,21556,21566,21568,21576,21609,21621,21625,21644,21649,21655,21663,21674,21698,21702,21710,21742,21780,21784,21800,21803,21834,21842,21847,21868,21898,21902,21923,21948,21967,22029,22043,22045,22053,22055,22105,22109,22123-22124,22341,22692,22695,22739,22799,22846,22914,22986,22996,23040,23176,23354,23531,23557,23608,23679,23781,23965,23980,24007,24279,24511,24594,24606,24644,24854,24910,25003,25157,25240,25280,25337,25375,25462,25541,25546,25709,25931,26407,26415,26720,26872,26966,27015,27195,27444,27473,27482,27707,27892,27899,28122,28369,28465,28493,28543,28547,28641,28840,28973,29078,29243,29256,29810,29823,29977,30263,30303,30365,30544,30656,30697,30704,30718,30975,31059,31073,31109,31189,31195,31335,31337,31365,31625,31681,31731,31891,32345,32385,32528,32768-32780,32798,32815,32818,32931,33030,33249,33281,33354-33355,33459,33717,33744,33866,33872,34038,34079,34125,34358,34422,34433,34555,34570,34577-34580,34758,34796,34855,34861-34862,34892,35438,35702,35777,35794,36108,36206,36384,36458,36489,36669,36778,36893,36945,37144,37212,37393,37444,37602,37761,37783,37813,37843,38037,38063,38293,38412,38498,38615,39213,39217,39632,39683,39714,39723,39888,40019,40116,40441,40539,40622,40708,40711,40724,40732,40805,40847,40866,40915,41058,41081,41308,41370,41446,41524,41638,41702,41774,41896,41967,41971,42056,42172,42313,42431,42434,42508,42557,42577,42627,42639,43094,43195,43370,43514,43686,43824,43967,44101,44160,44179,44185,44190,44253,44334,44508,44923,44946,44968,45247,45380,45441,45685,45722,45818,45928,46093,46532,46836,47624,47765,47772,47808,47915,47981,48078,48189,48255,48455,48489,48761,49152-49163,49165-49182,49184-49202,49204-49205,49207-49216,49220,49222,49226,49259,49262,49306,49350,49360,49393,49396,49503,49640,49968,50099,50164,50497,50612,50708,50919,51255,51456,51554,51586,51690,51717,51905,51972,52144,52225,52503,53006,53037,53571,53589,53838,54094,54114,54281,54321,54711,54807,54925,55043,55544,55587,56141,57172,57409-57410,57813,57843,57958,57977,58002,58075,58178,58419,58631,58640,58797,59193,59207,59765,59846,60172,60381,60423,61024,61142,61319,61322,61370,61412,61481,61550,61685,61961,62154,62287,62575,62677,62699,62958,63420,63555,64080,64481,64513,64590,64727,65024";
        let top_1000_udp_ports = match simple_top_ports_parser(top_1000_udp_ports_str) {
            Ok(t) => t,
            Err(e) => panic!("top_1000_udp_ports parser error: {e}"),
        };
        println!("{}", top_1000_udp_ports.len());
        // println!("{:?}", top_1000_tcp_ports);
    }

    #[test]
    fn test_mac_scan() {
        let mut pistol = Pistol::new();
        pistol.set_max_retries(2);
        pistol.set_timeout(0.5);
        // pistol.set_log_level("debug");

        let targets = MacScanTarget::from_subnet("192.168.5.0/24", None).unwrap();
        let ret = pistol.mac_scan(&targets).unwrap();
        println!("{}", ret);
    }
    #[test]
    fn test_arp_scan_raw() {
        let mut pistol = Pistol::new();
        pistol.set_max_retries(2);
        pistol.set_timeout(0.5);
        // pistol.set_log_level("debug");

        let dst_ipv4 = Ipv4Addr::new(192, 168, 5, 1);
        let (mac, rtt) = pistol.arp_scan_raw(dst_ipv4).unwrap();
        println!("{:?}({:.2}s)", mac, rtt.as_secs_f32());

        println!("============");

        let dst_ipv4 = Ipv4Addr::new(192, 168, 5, 131);
        let (mac, rtt) = pistol.arp_scan_raw(dst_ipv4).unwrap();
        println!("{:?}({:.2}s)", mac, rtt.as_secs_f32());
    }
    #[test]
    fn test_ndp_ns_scan_raw() {
        let mut pistol = Pistol::new();
        pistol.set_max_retries(2);
        pistol.set_timeout(1.5);
        // pistol.set_log_level("debug");

        // fe80::20c:29ff:fecf:622f
        let dst_ipv6 = Ipv6Addr::new(0xfe80, 0, 0, 0, 0x20c, 0x29ff, 0xfecf, 0x622f);
        let (mac, rtt) = pistol.ndp_ns_scan_raw(dst_ipv6).unwrap();
        println!("{:?}({:.2}s)", mac, rtt.as_secs_f32());
    }
    #[test]
    fn test_tcp_send_test() {
        let mut pistol = Pistol::new();
        pistol.set_max_retries(1);
        pistol.set_timeout(3.5);
        pistol.set_log_level("debug");
        pistol.set_interface("ens33");

        let dst_addr = IpAddr::V4(Ipv4Addr::new(192, 168, 5, 131));
        let dst_port = 22;
        let src_addr = None;
        let src_port = None;

        pistol
            .tcp_send_test(dst_addr, dst_port, src_addr, src_port)
            .unwrap();
    }
    #[test]
    fn test_tcp_syn_scan() {
        let mut pistol = Pistol::new();
        pistol.set_max_retries(2);
        pistol.set_timeout(1.5);
        pistol.set_log_level("debug");

        let src_ipv4 = None;
        let src_port = None;
        let targets = vec![PortScanTarget::new(
            IpAddr::V4(Ipv4Addr::new(192, 168, 5, 131)),
            vec![22, 80, 443, 8080],
            src_ipv4,
            src_port,
        )];
        let ret = pistol.tcp_syn_scan(&targets).unwrap();
        println!("{}", ret);
    }
    #[test]
    fn test_tcp_syn_scan_loopback() {
        let mut pistol = Pistol::new();
        pistol.set_max_retries(2);
        pistol.set_timeout(1.5);
        // pistol.set_log_level("debug");

        let src_ipv4 = None;
        let src_port = None;
        let targets = vec![PortScanTarget::new(
            IpAddr::V4(Ipv4Addr::new(192, 168, 5, 3)),
            vec![22, 80, 443],
            src_ipv4,
            src_port,
        )];
        let ret = pistol.tcp_syn_scan(&targets).unwrap();
        println!("{}", ret);
    }
    #[test]
    fn test_tcp_syn_scan_many_ports() {
        let mut pistol = Pistol::new();
        pistol.set_max_retries(1);
        pistol.set_timeout(0.5);
        pistol.set_send_interval(1000_000);
        // pistol.set_log_level("debug");

        let src_ipv4 = None;
        let src_port = None;
        let dst_ports: Vec<u16> = (22..10240).collect();
        // let dst_ports: Vec<u16> = (22..1024).collect();
        let targets = vec![PortScanTarget::new(
            IpAddr::V4(Ipv4Addr::new(192, 168, 5, 131)),
            // vec![22, 80, 443],
            dst_ports,
            src_ipv4,
            src_port,
        )];
        let ret = pistol.tcp_syn_scan(&targets).unwrap();
        println!("{}", ret.as_str(true));
    }
    #[test]
    fn test_tcp_connect_scan() {
        let mut pistol = Pistol::new();
        pistol.set_max_retries(2);
        pistol.set_timeout(1.5);
        // pistol.set_log_level("debug");

        let src_ipv4 = None;
        let src_port = None;

        let dst_ports: Vec<u16> = (22..10240).collect();

        let targets = vec![PortScanTarget::new(
            IpAddr::V4(Ipv4Addr::new(192, 168, 5, 78)),
            // vec![22, 80, 443],
            dst_ports,
            src_ipv4,
            src_port,
        )];
        let ret = pistol.tcp_connect_scan(&targets).unwrap();
        println!("{}", ret);
    }
    #[test]
    fn nmap_fingerprint_parse() {
        let nmap_fingerprint_str_1 = r#"
OS:SCAN(V=7.95%E=4%D=4/8%OT=22%CT=1%CU=33689%PV=Y%DS=1%DC=D%G=Y%M=000C29%TM
OS:=69D5CAA9%P=x86_64-pc-linux-gnu)SEQ(SP=106%GCD=1%ISR=10C%TI=Z%CI=Z%II=I%
OS:TS=A)OPS(O1=M5B4ST11NW7%O2=M5B4ST11NW7%O3=M5B4NNT11NW7%O4=M5B4ST11NW7%O5
OS:=M5B4ST11NW7%O6=M5B4ST11)WIN(W1=FE88%W2=FE88%W3=FE88%W4=FE88%W5=FE88%W6=
OS:FE88)ECN(R=Y%DF=Y%T=40%W=FAF0%O=M5B4NNSNW7%CC=Y%Q=)T1(R=Y%DF=Y%T=40%S=O%
OS:A=S+%F=AS%RD=0%Q=)T2(R=N)T3(R=N)T4(R=Y%DF=Y%T=40%W=0%S=A%A=Z%F=R%O=%RD=0
OS:%Q=)T5(R=Y%DF=Y%T=40%W=0%S=Z%A=S+%F=AR%O=%RD=0%Q=)T6(R=Y%DF=Y%T=40%W=0%S
OS:=A%A=Z%F=R%O=%RD=0%Q=)T7(R=Y%DF=Y%T=40%W=0%S=Z%A=S+%F=AR%O=%RD=0%Q=)U1(R
OS:=Y%DF=N%T=40%IPL=164%UN=0%RIPL=G%RID=G%RIPCK=G%RUCK=G%RUD=G)IE(R=Y%DFI=N
OS:%T=40%CD=S)
        "#;

        let nmap_fingerprint_str_2 = r#"
OS:SCAN(V=7.95%E=6%D=4/10%OT=22%CT=1%CU=39522%PV=N%DS=1%DC=D%G=Y%M=000C29%
OS:TM=69D89D60%P=x86_64-pc-linux-gnu)S1(P=600afba800280640XX{32}0016dc2080
OS:1dc3eb902f924fa012fb0497db0000020405a00402080a64bc095dff{4}01030307%ST=
OS:0.066357%RT=0.067442)S2(P=600ca84800280640XX{32}0016dc215b32f0b5902f925
OS:0a012fb048f950000020405a00402080a64bc09c2ff{4}01030307%ST=0.167066%RT=0
OS:.168701)S3(P=600f6bd000280640XX{32}0016dc22a401dc18902f9251a012fb045dff
OS:0000020405a00101080a64bc0a25ff{4}01030307%ST=0.266399%RT=0.267526)S4(P=
OS:600a472000280640XX{32}0016dc230f1b2d99902f9252a012fb049dfd0000020405a00
OS:402080a64bc0a8aff{4}01030307%ST=0.366418%RT=0.368311)S5(P=6004e96d00280
OS:640XX{32}0016dc243b8e8c8c902f9253a012fb0412310000020405a00402080a64bc0a
OS:eeff{4}01030307%ST=0.466902%RT=0.468592)S6(P=60098d8700240640XX{32}0016
OS:dc25e6dc01a2902f92549012fb0405750000020405a00402080a64bc0b52ff{4}%ST=0.
OS:567063%RT=0.568934)IE1(P=60020d4f00803a40XX{32}8109ce22abcd00{122}%ST=0
OS:.577348%RT=0.57842)IE2(P=6000be3b00583a40XX{32}0401cf8400{3}38600123450
OS:028002bXX{32}3c00010400{4}2b00010400{12}3a00010400{4}8000cfa2abcd0001%S
OS:T=0.627685%RT=0.62877)NS(P=6000{4}183affXX{32}880028c64000{3}XX{16}%ST=
OS:0.678277%RT=0.680291)U1(P=60019b5b01643a40XX{32}010464ad00{4}6001234501
OS:34112fXX{32}dcd49a620134189a43{300}%ST=0.728731%RT=0.730218)TECN(P=600b
OS:381200200640XX{32}0016dc263b9e7337902f92558052fd20bfd10000020405a001010
OS:40201030307%ST=0.777863%RT=0.778755)T4(P=600d6f2c00140640XX{32}0016dc29
OS:8003f61200{4}50040000593f0000%ST=0.927796%RT=0.928591)T5(P=6003faba0014
OS:0640XX{32}0001dc2a00{4}902f925950140000acd00000%ST=0.979184%RT=0.980317
OS:)T6(P=600dbc2500140640XX{32}0001dc2b615402f000{4}500400006b240000%ST=1.
OS:02978%RT=1.0318)T7(P=6002983800140640XX{32}0001dc2c00{4}902f925b5014000
OS:0accc0000%ST=1.0802%RT=1.0814)EXTRA(FL=12345)
        "#;

        let process = |input: &str| -> String {
            let mut rets: Vec<String> = Vec::new();
            let mut last_line: Option<String> = None;
            for line in input.lines() {
                let line = line.trim();
                if line.len() == 0 {
                    continue;
                }

                let line_fix = line.replace("OS:", "");
                if !line_fix.contains(")") {
                    match &last_line {
                        Some(l) => {
                            let line_cb = format!("{}{}", l, line_fix);
                            last_line = Some(line_cb);
                        }
                        None => {
                            last_line = Some(line_fix);
                        }
                    }
                } else {
                    let line_split: Vec<&str> = line_fix.split(")").collect();
                    match last_line {
                        Some(l) => {
                            let line_cb = format!("{}{})", l, line_split[0]);
                            rets.push(line_cb);
                            last_line = Some(line_split[1].to_string());
                        }
                        None => {
                            let line_cb = format!("{})", line_split[0]);
                            rets.push(line_cb);
                            last_line = Some(line_split[1].to_string());
                        }
                    }
                }
            }
            let rets_str = rets.join("\n");
            return rets_str;
        };

        let rets_str_1 = process(nmap_fingerprint_str_1);
        println!("{}", rets_str_1);
        println!("-----------------------------");
        let rets_str_2 = process(nmap_fingerprint_str_2);
        println!("{}", rets_str_2);
    }
    #[test]
    fn test_os_detect() {
        // nmap
        // SCAN(V=7.95%E=4%D=4/7%OT=22%CT=1%CU=34013%PV=Y%DS=1%DC=D%G=Y%M=000C29%TM=69D4D116%P=x86_64-pc-linux-gnu)
        // SEQ(SP=108%GCD=1%ISR=10B%TI=Z%CI=Z%II=I%TS=A)
        // OPS(O1=M5B4ST11NW7%O2=M5B4ST11NW7%O3=M5B4NNT11NW7%O4=M5B4ST11NW7%O5=M5B4ST11NW7%O6=M5B4ST11)
        // WIN(W1=FE88%W2=FE88%W3=FE88%W4=FE88%W5=FE88%W6=FE88)
        // ECN(R=Y%DF=Y%T=40%W=FAF0%O=M5B4NNSNW7%CC=Y%Q=)
        // T1(R=Y%DF=Y%T=40%S=O%A=S+%F=AS%RD=0%Q=)
        // T2(R=N)
        // T3(R=N)
        // T4(R=Y%DF=Y%T=40%W=0%S=A%A=Z%F=R%O=%RD=0%Q=)
        // T5(R=Y%DF=Y%T=40%W=0%S=Z%A=S+%F=AR%O=%RD=0%Q=)
        // T6(R=Y%DF=Y%T=40%W=0%S=A%A=Z%F=R%O=%RD=0%Q=)
        // T7(R=Y%DF=Y%T=40%W=0%S=Z%A=S+%F=AR%O=%RD=0%Q=)
        // U1(R=Y%DF=N%T=40%IPL=164%UN=0%RIPL=G%RID=G%RIPCK=G%RUCK=G%RUD=G)
        // IE(R=Y%DFI=N%T=40%CD=S)

        let mut pistol = Pistol::new();
        pistol.set_max_retries(2);
        pistol.set_timeout(2.5);
        // pistol.set_log_level("debug");

        let dst_addr = IpAddr::V4(Ipv4Addr::new(192, 168, 5, 78));
        // `dst_open_tcp_port` must be a certain open tcp port.
        let dst_open_tcp_port = 22;
        // `dst_closed_tcp_port` must be a certain closed tcp port.
        let dst_closed_tcp_port = 8765;
        // `dst_closed_udp_port` must be a certain closed udp port.
        let dst_closed_udp_port = 9876;
        let target = OsDetectTarget::new(
            dst_addr,
            dst_open_tcp_port, // The order of these three ports cannot be disrupted.
            dst_closed_tcp_port,
            dst_closed_udp_port,
        );
        let top_k = 3;
        let threads = 8;

        // The `fingerprint` is the obtained fingerprint of the target OS.
        // Return the `top_k` best results (the number of os detect result may not equal to `top_k`), sorted by score.
        let ret = pistol.os_detect(&[target], threads, top_k).unwrap();
        println!("{}", ret);

        for d in ret.detect_reports {
            // print finger print
            println!("{}", d);
        }
    }
    #[test]
    fn test_icmp_trace() {
        let mut pistol = Pistol::new();
        pistol.set_max_retries(2);
        pistol.set_timeout(0.5);
        pistol.set_log_level("debug");

        let dst_ipv6 = Ipv6Addr::new(0xfe80, 0, 0, 0, 0xc395, 0xcac0, 0x2c61, 0x5162);
        let src_addr = None;
        let ret = pistol.icmp_trace(dst_ipv6.into(), src_addr).unwrap();
        println!("{}", ret);
    }
    #[test]
    fn test_syn_trace() {
        let mut pistol = Pistol::new();
        pistol.set_max_retries(2);
        pistol.set_timeout(0.5);
        pistol.set_log_level("debug");

        let dst_ipv6 = Ipv6Addr::new(0xfe80, 0, 0, 0, 0xc395, 0xcac0, 0x2c61, 0x5162);
        let dst_port = Some(22);
        let src_addr = None;
        let src_port = None;
        let ret = pistol
            .syn_trace(dst_ipv6.into(), dst_port, src_addr, src_port)
            .unwrap();
        println!("{}", ret);
    }
    #[test]
    fn test_syn_trace2() {
        let mut pistol = Pistol::new();
        pistol.set_max_retries(2);
        pistol.set_timeout(0.5);
        pistol.set_log_level("debug");

        let dst_ipv4 = Ipv4Addr::new(192, 168, 1, 44);
        let dst_port = Some(22);
        let src_addr = None;
        let src_port = None;
        let ret = pistol
            .syn_trace(dst_ipv4.into(), dst_port, src_addr, src_port)
            .unwrap();
        println!("{}", ret);
    }
    #[test]
    fn test_os_detect6() {
        // nmap
        // SCAN(V=7.95%E=6%D=4/10%OT=22%CT=1%CU=39522%PV=N%DS=1%DC=D%G=Y%M=000C29%TM=69D89D60%P=x86_64-pc-linux-gnu)
        // S1(P=600afba800280640XX{32}0016dc20801dc3eb902f924fa012fb0497db0000020405a00402080a64bc095dff{4}01030307%ST=0.066357%RT=0.067442)
        // S2(P=600ca84800280640XX{32}0016dc215b32f0b5902f9250a012fb048f950000020405a00402080a64bc09c2ff{4}01030307%ST=0.167066%RT=0.168701)
        // S3(P=600f6bd000280640XX{32}0016dc22a401dc18902f9251a012fb045dff0000020405a00101080a64bc0a25ff{4}01030307%ST=0.266399%RT=0.267526)
        // S4(P=600a472000280640XX{32}0016dc230f1b2d99902f9252a012fb049dfd0000020405a00402080a64bc0a8aff{4}01030307%ST=0.366418%RT=0.368311)
        // S5(P=6004e96d00280640XX{32}0016dc243b8e8c8c902f9253a012fb0412310000020405a00402080a64bc0aeeff{4}01030307%ST=0.466902%RT=0.468592)
        // S6(P=60098d8700240640XX{32}0016dc25e6dc01a2902f92549012fb0405750000020405a00402080a64bc0b52ff{4}%ST=0.567063%RT=0.568934)
        // IE1(P=60020d4f00803a40XX{32}8109ce22abcd00{122}%ST=0.577348%RT=0.57842)
        // IE2(P=6000be3b00583a40XX{32}0401cf8400{3}38600123450028002bXX{32}3c00010400{4}2b00010400{12}3a00010400{4}8000cfa2abcd0001%ST=0.627685%RT=0.62877)
        // NS(P=6000{4}183affXX{32}880028c64000{3}XX{16}%ST=0.678277%RT=0.680291)
        // U1(P=60019b5b01643a40XX{32}010464ad00{4}600123450134112fXX{32}dcd49a620134189a43{300}%ST=0.728731%RT=0.730218)
        // TECN(P=600b381200200640XX{32}0016dc263b9e7337902f92558052fd20bfd10000020405a00101040201030307%ST=0.777863%RT=0.778755)
        // T4(P=600d6f2c00140640XX{32}0016dc298003f61200{4}50040000593f0000%ST=0.927796%RT=0.928591)
        // T5(P=6003faba00140640XX{32}0001dc2a00{4}902f925950140000acd00000%ST=0.979184%RT=0.980317)
        // T6(P=600dbc2500140640XX{32}0001dc2b615402f000{4}500400006b240000%ST=1.02978%RT=1.0318)
        // T7(P=6002983800140640XX{32}0001dc2c00{4}902f925b50140000accc0000%ST=1.0802%RT=1.0814)

        let mut pistol = Pistol::new();
        pistol.set_max_retries(2);
        pistol.set_timeout(2.5);
        // pistol.set_log_level("debug");

        // fe80::c395:cac0:2c61:5162
        let dst_addr = IpAddr::V6(Ipv6Addr::new(
            0xfe80, 0, 0, 0, 0xc395, 0xcac0, 0x2c61, 0x5162,
        ));
        // `dst_open_tcp_port` must be a certain open tcp port.
        let dst_open_tcp_port = 22;
        // `dst_closed_tcp_port` must be a certain closed tcp port.
        let dst_closed_tcp_port = 8765;
        // `dst_closed_udp_port` must be a certain closed udp port.
        let dst_closed_udp_port = 9876;
        let target = OsDetectTarget::new(
            dst_addr.into(),
            dst_open_tcp_port, // The order of these three ports cannot be disrupted.
            dst_closed_tcp_port,
            dst_closed_udp_port,
        );
        let top_k = 3;
        let threads = 8;

        // The `fingerprint` is the obtained fingerprint of the target OS.
        // Return the `top_k` best results (the number of os detect result may not equal to `top_k`), sorted by score.
        let ret = pistol.os_detect(&[target], threads, top_k).unwrap();
        println!("{}", ret);

        for d in ret.detect_reports {
            // print finger print
            println!("{}", d);
        }
    }
    #[test]
    fn test_vs_scan() {
        let mut pistol = Pistol::new();
        pistol.set_max_retries(2);
        pistol.set_timeout(2.5);

        let dst_addr = Ipv4Addr::new(192, 168, 5, 78);
        // only_null_probe = true, only_tcp_recommended = any, only_udp_recomended = any: only try the NULL probe (for TCP)
        // only_tcp_recommended = true: only try the tcp probe recommended port
        // only_udp_recommended = true: only try the udp probe recommended port
        let (only_null_probe, only_tcp_recommended, only_udp_recommended) = (false, true, true);
        let target = VersionScanTarget::new(
            dst_addr.into(),
            vec![22, 80, 8080],
            only_null_probe,
            only_tcp_recommended,
            only_udp_recommended,
        );
        let intensity = 7; // nmap default
        let threads = 8;
        let ret = pistol.vs_scan(&[target], threads, intensity).unwrap();
        println!("{}", ret);
    }
    #[test]
    fn example_mac_scan() {
        let mut pistol = Pistol::new();
        // set the timeout same as `arp-scan`
        pistol.set_timeout(0.5);
        // set the max_retries same as `arp-scan`
        pistol.set_max_retries(2);
        // pistol.set_log_level("debug");

        let targets = MacScanTarget::from_subnet("192.168.5.0/24", None).unwrap();
        let ret = pistol.mac_scan(&targets).unwrap();
        println!("{}", ret);
    }
    #[test]
    fn example_tcp_syn_scan() {
        let mut pistol = Pistol::new();
        pistol.set_timeout(0.5);
        // Number of max_retries, it can also be understood as the maximum number of unsuccessful retries.
        // For example, here, 2 means that after the first detection the target port is closed, then an additional detection will be performed.
        pistol.set_max_retries(2);
        pistol.set_log_level("debug");

        // When using scanning, please use a real local address to get the return packet.
        // And for flood attacks, please consider using a fake address.
        // If the value here is None, the programme will automatically look up the available addresses from the existing interfaces on the device.
        // In some complex network environments, if the program cannot automatically identify the source IP address, you can set the source IP address manually here.
        let src_addr = None;
        // If the value of `source port` is `None`, the program will generate the source port randomly.
        let src_port = None;
        let start = Ipv4Addr::new(192, 168, 5, 1);
        let end = Ipv4Addr::new(192, 168, 5, 10);
        // The destination address is from 192.168.5.1 to 192.168.5.10.
        let subnet = CrossIpv4Pool::new(start, end).unwrap();
        let mut targets = vec![];
        for ip in subnet {
            // Test with a example port `22`
            let host = PortScanTarget::new(IpAddr::V4(ip), vec![22], src_addr, src_port);
            targets.push(host);
        }
        let ret = pistol.tcp_syn_scan(&targets).unwrap();
        println!("{}", ret);
    }
    #[test]
    fn example_os_detect() {
        let mut pistol = Pistol::new();
        pistol.set_max_retries(2);
        pistol.set_timeout(2.5);

        let dst_ipv4 = Ipv4Addr::new(192, 168, 5, 5);
        // `dst_open_tcp_port` must be a certain open tcp port.
        let dst_open_tcp_port = 22;
        // `dst_closed_tcp_port` must be a certain closed tcp port.
        let dst_closed_tcp_port = 8765;
        // `dst_closed_udp_port` must be a certain closed udp port.
        let dst_closed_udp_port = 9876;
        let target = OsDetectTarget::new(
            dst_ipv4.into(),
            dst_open_tcp_port, // The order of these three ports cannot be disrupted.
            dst_closed_tcp_port,
            dst_closed_udp_port,
        );
        let top_k = 3;
        let threads = 8;

        // The `fingerprint` is the obtained fingerprint of the target OS.
        // Return the `top_k` best results (the number of os detect result may not equal to `top_k`), sorted by score.
        let ret = pistol.os_detect(&[target], threads, top_k).unwrap();
        println!("{}", ret);
    }
    #[test]
    fn example_os_detect_ipv6() {
        let mut pistol = Pistol::new();
        pistol.set_timeout(2.5);

        let dst_ipv6 = Ipv6Addr::from_str("fe80::20c:29ff:fe2c:9e4").unwrap();
        let dst_open_tcp_port = 22;
        let dst_closed_tcp_port = 8765;
        let dst_closed_udp_port = 9876;
        let target = OsDetectTarget::new(
            dst_ipv6.into(),
            dst_open_tcp_port, // The order of these three ports cannot be disrupted.
            dst_closed_tcp_port,
            dst_closed_udp_port,
        );

        let top_k = 3;
        let threads = 8;
        let ret = pistol.os_detect(&[target], threads, top_k).unwrap();
        println!("{}", ret);
    }
    #[test]
    fn example_vs_scan() {
        let mut pistol = Pistol::new();
        pistol.set_max_retries(2);
        pistol.set_timeout(2.5);

        let dst_addr = Ipv4Addr::new(192, 168, 5, 5);
        let (only_null_probe, only_tcp_recommended, only_udp_recommended) = (false, true, true);
        let target = VersionScanTarget::new(
            IpAddr::V4(dst_addr),
            vec![22, 80, 8080],
            only_null_probe,
            only_tcp_recommended,
            only_udp_recommended,
        );
        // only_null_probe = true, only_tcp_recommended = any, only_udp_recomended = any: only try the NULL probe (for TCP)
        // only_tcp_recommended = true: only try the tcp probe recommended port
        // only_udp_recommended = true: only try the udp probe recommended port
        let intensity = 7; // nmap default
        let threads = 8;
        let ret = pistol.vs_scan(&[target], threads, intensity).unwrap();
        println!("{}", ret);
    }
}
