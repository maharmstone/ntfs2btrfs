/* Copyright (c) Mark Harmstone 2020
 *
 * This file is part of ntfs2btrfs.
 *
 * Ntfs2btrfs is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public Licence as published by
 * the Free Software Foundation, either version 2 of the Licence, or
 * (at your option) any later version.
 *
 * Ntfs2btrfs is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public Licence for more details.
 *
 * You should have received a copy of the GNU General Public Licence
 * along with Ntfs2btrfs. If not, see <https://www.gnu.org/licenses/>. */

#include "ntfs2btrfs.h"
#include "xxhash.h"

#if defined(__i386__) || defined(__x86_64__)
#ifndef _MSC_VER
#include <cpuid.h>
#else
#include <intrin.h>
#endif
#endif

#include <iostream>
#include <new>
#include <chrono>
#include <random>
#include <locale>
#include <span>
#include <optional>
#include <print>
#include <string.h>
#include <list>
#include <map>
#include <getopt.h>
#include <assert.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <sys/mman.h>
#include <signal.h>
#include <unistd.h>
#endif

#if !defined(_WIN32) && !defined(__FreeBSD__)
#define USE_MMAP
#endif

#include "config.h"

import crc32c;
import formatted_error;
import compress;
import decomp;
import rollback;
import sha256;
import blake2b;
import cxxbtrfs;
import ntfs;
import buffer_t;
import unicode;

using namespace std;

struct space {
    space(uint64_t offset, uint64_t length) : offset(offset), length(length) { }

    uint64_t offset;
    uint64_t length;
};

struct chunk {
    chunk(uint64_t offset, uint64_t length, uint64_t disk_start, uint64_t type) : offset(offset), length(length), disk_start(disk_start), type(type) { }

    uint64_t offset;
    uint64_t length;
    uint64_t disk_start;
    uint64_t type;
    list<space> space_list;
    bool added = false;
    uint64_t used = 0;
};

struct data_alloc {
    data_alloc(uint64_t offset, uint64_t length, uint64_t inode = 0, uint64_t file_offset = 0, bool relocated = false, bool not_in_img = false) :
    offset(offset), length(length), inode(inode), file_offset(file_offset), relocated(relocated), not_in_img(not_in_img) { }

    uint64_t offset;
    uint64_t length;
    uint64_t inode;
    uint64_t file_offset;
    bool relocated;
    bool not_in_img;
};

class root {
public:
    root(uint64_t id) : id(id) { }

    void create_trees(root& extent_root, enum btrfs_csum_type csum_type);
    void write_trees(ntfs& dev);

    uint64_t id;
    map<btrfs_key, buffer_t> items;
    list<buffer_t> trees;
    uint64_t tree_addr;
    uint8_t level;
    uint64_t metadata_size = 0;
    list<pair<uint64_t, uint8_t>> addresses, old_addresses;
    bool allocations_done = false;
    bool readonly = false;
    map<uint64_t, uint64_t> dir_seqs;
    map<uint64_t, uint64_t> dir_size;
};

struct relocation {
    relocation(uint64_t old_start, uint64_t length, uint64_t new_start) : old_start(old_start), length(length), new_start(new_start) { }

    uint64_t old_start;
    uint64_t length;
    uint64_t new_start;
};

static list<chunk> chunks;
static list<root> roots;
static uint32_t tree_size = 0x4000; // FIXME
static list<space> space_list;
static bool chunks_changed;
static uint64_t data_size = 0;
static btrfs_uuid fs_uuid, chunk_uuid, dev_uuid, subvol_uuid;
static list<relocation> relocs;
static uint64_t device_size, orig_device_size;
static bool reloc_last_sector = false;
static uint64_t mapped_inodes = 0, rewritten_inodes = 0, inline_inodes = 0;
static uint64_t last_chunk_end;

static const uint64_t stripe_length = 0x10000;
static const uint64_t chunk_virt_offset = 0x100000;
static const uint64_t dummy_inode = 0xffffffffffffffff; // protected data

static const uint64_t first_ntfs_inode = 24;

static const uint64_t data_chunk_size = 128 * 1024 * 1024; // FIXME

static const uint64_t inode_offset = 0x101;

static const uint16_t max_inline = 2048;
static const uint64_t max_extent_size = 0x8000000; // 128 MB
static const uint64_t max_comp_extent_size = 0x20000; // 128 KB

static const uint64_t reserved_area = 0x100000; // 1MB

static constexpr char chunk_error_message[] = "Could not find enough space to create new chunk. Try clearing a few gigabytes of space, or defragging.";

#define EA_NTACL "security.NTACL"
#define EA_NTACL_HASH 0x45922146

#define EA_DOSATTRIB "user.DOSATTRIB"
#define EA_DOSATTRIB_HASH 0x914f9939

#define EA_REPARSE "user.reparse"
#define EA_REPARSE_HASH 0xfabad1fe

#define EA_CAP "security.capability"
#define EA_CAP_HASH 0x7c3650b1

#pragma pack(push,1)

typedef struct {
    btrfs_extent_item extent_item;
    btrfs_extent_inline_ref eir;
} metadata_item;

typedef struct {
    btrfs_extent_item extent_item;
    btrfs_key_type type;
    btrfs_extent_data_ref edr;
} data_item;

typedef struct {
    btrfs_extent_item extent_item;
    btrfs_key_type type1;
    btrfs_extent_data_ref edr1;
    btrfs_key_type type2;
    btrfs_extent_data_ref edr2;
} data_item2;

#pragma pack(pop)

using runs_t = map<uint64_t, list<data_alloc>>;

static void space_list_remove(list<space>& space_list, uint64_t offset, uint64_t length) {
    auto it = space_list.begin();

    while (it != space_list.end()) {
        if (it->offset > offset + length)
            return;

        if (it->offset >= offset && it->offset + it->length <= offset + length) { // remove entry entirely
            auto it2 = it;

            it2++;
            space_list.erase(it);
            it = it2;
            continue;
        } else if (offset + length > it->offset && offset + length < it->offset + it->length) {
            if (offset > it->offset) { // cut out hole
                space_list.insert(it, space(it->offset, offset - it->offset));

                it->length = it->offset + it->length - offset - length;
                it->offset = offset + length;

                return;
            } else { // remove start of entry
                it->length -= offset + length - it->offset;
                it->offset = offset + length;
            }
        } else if (offset > it->offset && offset < it->offset + it->length) // remove end of entry
            it->length = offset - it->offset;

        it++;
    }
}

static void remove_superblocks(chunk& c) {
    unsigned int i = 0;

    // FIXME - DUP

    while (btrfs_superblock_addrs[i] != 0) {
        if (c.disk_start + c.length > btrfs_superblock_addrs[i] && c.disk_start < btrfs_superblock_addrs[i] + stripe_length) {
            uint64_t start = max(c.offset, btrfs_superblock_addrs[i] - c.disk_start + c.offset);
            uint64_t end = min(c.offset + c.length, btrfs_superblock_addrs[i] + stripe_length - c.disk_start + c.offset);

            space_list_remove(c.space_list, start, end - start);
        }

        i++;
    }
}

static void create_data_chunks(ntfs& dev, const buffer_t& bmpdata) {
    uint64_t cluster_size = (uint64_t)dev.boot_sector->BytesPerSector * (uint64_t)dev.boot_sector->SectorsPerCluster;
    uint64_t addr = 0;

    // FIXME - make sure clusters_per_chunk is multiple of 8

    string_view bdsv{(char*)bmpdata.data(), bmpdata.size()};

    while (bdsv.length() > 0 && addr < device_size) {
        uint64_t chunk_length = min(device_size - addr, data_chunk_size);
        uint64_t clusters_per_chunk = chunk_length / cluster_size;
        string_view csv = bdsv.substr(0, (size_t)(clusters_per_chunk / 8));
        size_t len = csv.length();
        uint64_t run_start = 0, pos = 0;
        bool set = false;
        list<space> used;

        if (chunk_length % stripe_length != 0)
            chunk_length -= chunk_length % stripe_length;

        // FIXME - do by uint64_t if 64-bit processor?
        while (csv.size() >= sizeof(uint32_t)) {
            auto v = *(uint32_t*)csv.data();

            if ((!set && v == 0) || (set && v == 0xffffffff)) {
                pos += sizeof(uint32_t) * 8;
                csv = csv.substr(sizeof(uint32_t));
                continue;
            }

            if (!set && v == 0xffffffff) {
                run_start = pos;
                set = true;
                pos += sizeof(uint32_t) * 8;
            } else if (set && v == 0) {
                if (pos != run_start)
                    used.emplace_back(run_start, pos - run_start);

                set = false;
                pos += sizeof(uint32_t) * 8;
            } else {
                for (unsigned int i = 0; i < sizeof(uint32_t) * 8; i++) {
                    if (v & 1) {
                        if (!set) {
                            run_start = pos;
                            set = true;
                        }
                    } else {
                        if (set) {
                            if (pos != run_start)
                                used.emplace_back(run_start, pos - run_start);

                            set = false;
                        }
                    }

                    v >>= 1;
                    pos++;
                }
            }

            csv = csv.substr(sizeof(uint32_t));
        }

        while (!csv.empty()) {
            auto v = *(uint8_t*)csv.data();

            if ((!set && v == 0) || (set && v == 0xff)) {
                pos++;
                csv = csv.substr(1);
                continue;
            }

            if (!set && v == 0xff) {
                run_start = pos;
                set = true;
                pos += 8;
            } else if (set && v == 0) {
                if (pos != run_start)
                    used.emplace_back(run_start, pos - run_start);

                set = false;
                pos += 8;
            } else {
                for (unsigned int i = 0; i < 8; i++) {
                    if (v & 1) {
                        if (!set) {
                            run_start = pos;
                            set = true;
                        }
                    } else {
                        if (set) {
                            if (pos != run_start)
                                used.emplace_back(run_start, pos - run_start);

                            set = false;
                        }
                    }

                    v >>= 1;
                    pos++;
                }
            }

            csv = csv.substr(1);
        }

        if (set && run_start != pos)
            used.emplace_back(run_start, pos - run_start);

        if (!used.empty()) {
            uint64_t shift = addr > reserved_area ? 0 : (reserved_area - addr);

            space_list_remove(space_list, addr, chunk_length);
            chunks.emplace_back(addr + chunk_virt_offset + shift,
                                chunk_length - shift, addr + shift,
                                BTRFS_BLOCK_GROUP_DATA);

            auto& c = chunks.back();
            uint64_t last = 0;

            for (const auto& u : used) {
                if (u.offset > last)
                    c.space_list.emplace_back(addr + chunk_virt_offset + (last * cluster_size), (u.offset - last) * cluster_size);

                last = u.offset + u.length;
            }

            if (last * cluster_size < chunk_length)
                c.space_list.emplace_back(addr + chunk_virt_offset + (last * cluster_size), chunk_length - (last * cluster_size));

            remove_superblocks(c);

            if (shift != 0)
                space_list_remove(c.space_list, addr + chunk_virt_offset, shift);
        }

        addr += data_chunk_size;
        bdsv = bdsv.substr(len);
    }

    last_chunk_end = chunks.back().offset - chunk_virt_offset + chunks.back().length;
}

static void add_item(root& r, uint64_t obj_id, btrfs_key_type obj_type, uint64_t offset, const buffer_t& buf) {
    auto ret = r.items.emplace(btrfs_key{obj_id, obj_type, offset}, buf);

    if (!ret.second)
        throw formatted_error("Could not insert entry ({:x}, {}, {:x}) into root items list.", obj_id, obj_type, offset);
}

static void add_item_move(root& r, uint64_t obj_id, btrfs_key_type obj_type, uint64_t offset, buffer_t& buf) {
    auto ret = r.items.emplace(btrfs_key{obj_id, obj_type, offset}, buffer_t{});

    if (!ret.second)
        throw formatted_error("Could not insert entry ({:x}, {}, {:x}) into root items list.", obj_id, obj_type, offset);

    auto& it = ret.first->second;

    it.swap(buf);
}

static void add_item(root& r, uint64_t obj_id, btrfs_key_type obj_type, uint64_t offset, const void* data, uint16_t len) {
    auto ret = r.items.emplace(btrfs_key{obj_id, obj_type, offset}, buffer_t(len));

    if (!ret.second)
        throw formatted_error("Could not insert entry ({:x}, {}, {:x}) into root items list.", obj_id, obj_type, offset);

    auto& it = ret.first->second;

    memcpy(it.data(), data, len);
}

static void add_chunk(root& chunk_root, root& devtree_root, root& extent_root, const chunk& c) {
    btrfs_chunk ci1s;
    btrfs_dev_extent de;
    btrfs_block_group_item bgi;

    memset(&ci1s, 0, sizeof(btrfs_chunk));

    ci1s.length = c.length;
    ci1s.owner = BTRFS_EXTENT_TREE_OBJECTID;
    ci1s.stripe_len = 0x10000;
    ci1s.type = c.type;
    ci1s.io_align = 0x10000;
    ci1s.io_width = 0x10000;
    ci1s.sector_size = 0x1000; // FIXME - get from superblock
    ci1s.num_stripes = 1;
    ci1s.sub_stripes = 1;
    ci1s.stripe[0].devid = 1;
    ci1s.stripe[0].offset = c.disk_start;
    ci1s.stripe[0].dev_uuid = dev_uuid;

    add_item(chunk_root, 0x100, btrfs_key_type::CHUNK_ITEM, c.offset, &ci1s, sizeof(ci1s));

    de.chunk_tree = BTRFS_CHUNK_TREE_OBJECTID;
    de.chunk_objectid = 0x100;
    de.chunk_offset = c.offset;
    de.length = c.length;
    de.chunk_tree_uuid = chunk_uuid;

    add_item(devtree_root, 1, btrfs_key_type::DEV_EXTENT, c.disk_start, &de, sizeof(btrfs_dev_extent));

    bgi.chunk_objectid = 0x100;
    bgi.flags = c.type;
    // bgi.used gets set in update_extent_root

    add_item(extent_root, c.offset, btrfs_key_type::BLOCK_GROUP_ITEM, c.length, &bgi, sizeof(btrfs_block_group_item));
}

static uint64_t allocate_metadata(uint64_t r, root& extent_root, uint8_t level) {
    bool system_chunk = r == BTRFS_CHUNK_TREE_OBJECTID;
    uint64_t chunk_size, disk_offset;
    bool found = false;
    metadata_item mi;

    mi.extent_item.refs = 1;
    mi.extent_item.generation = 1;
    mi.extent_item.flags = BTRFS_EXTENT_FLAG_TREE_BLOCK;
    mi.eir.type = btrfs_key_type::TREE_BLOCK_REF;
    mi.eir.offset = r;

    for (auto& c : chunks) {
        if ((system_chunk && c.type & BTRFS_BLOCK_GROUP_SYSTEM) || (!system_chunk && c.type & BTRFS_BLOCK_GROUP_METADATA)) {
            for (auto it = c.space_list.begin(); it != c.space_list.end(); it++) {
                if (it->length >= tree_size) {
                    uint64_t addr = it->offset;

                    if (it->length == tree_size)
                        c.space_list.erase(it);
                    else {
                        it->offset += tree_size;
                        it->length -= tree_size;
                    }

                    c.used += tree_size;

                    add_item(extent_root, addr, btrfs_key_type::METADATA_ITEM, level, &mi, sizeof(metadata_item));

                    return addr;
                }
            }
        }
    }

    // create new chunk

    chunks_changed = true;

    if (system_chunk)
        chunk_size = 32 * 1024 * 1024;
    else
        chunk_size = 128 * 1024 * 1024; // FIXME

    for (const auto& s : space_list) {
        if (s.length >= chunk_size) {
            disk_offset = s.offset;
            space_list_remove(space_list, disk_offset, chunk_size);
            found = true;
            break;
        }
    }

    if (!found)
        throw formatted_error(chunk_error_message);

    chunks.emplace_back(disk_offset + chunk_virt_offset, chunk_size, disk_offset, system_chunk ? BTRFS_BLOCK_GROUP_SYSTEM : BTRFS_BLOCK_GROUP_METADATA);

    chunk& c = chunks.back();

    c.space_list.emplace_back(c.offset, c.length);

    remove_superblocks(c);

    for (auto it = c.space_list.begin(); it != c.space_list.end(); it++) {
        if (it->length >= tree_size) {
            uint64_t addr = it->offset;

            if (it->length == tree_size)
                c.space_list.erase(it);
            else {
                it->offset += tree_size;
                it->length -= tree_size;
            }

            c.used = tree_size;

            add_item(extent_root, addr, btrfs_key_type::METADATA_ITEM, level, &mi, sizeof(metadata_item));

            return addr;
        }
    }

    throw formatted_error("Could not allocate metadata address");
}

static uint64_t allocate_data(uint64_t length, bool change_used) {
    uint64_t disk_offset;
    bool found = false;

    for (auto& c : chunks) {
        if (c.type & BTRFS_BLOCK_GROUP_DATA) {
            for (auto it = c.space_list.begin(); it != c.space_list.end(); it++) {
                if (it->length >= length) {
                    uint64_t addr = it->offset;

                    if (it->length == length)
                        c.space_list.erase(it);
                    else {
                        it->offset += length;
                        it->length -= length;
                    }

                    if (change_used)
                        c.used += length;

                    return addr;
                }
            }
        }
    }

    // create new chunk

    chunks_changed = true;

    for (const auto& s : space_list) {
        if (s.length >= data_chunk_size) {
            disk_offset = s.offset;
            space_list_remove(space_list, disk_offset, data_chunk_size);
            found = true;
            break;
        }
    }

    if (!found)
        throw formatted_error(chunk_error_message);

    chunks.emplace_back(disk_offset + chunk_virt_offset, data_chunk_size, disk_offset, BTRFS_BLOCK_GROUP_DATA);

    chunk& c = chunks.back();

    c.space_list.emplace_back(c.offset, c.length);

    remove_superblocks(c);

    for (auto it = c.space_list.begin(); it != c.space_list.end(); it++) {
        if (it->length >= length) {
            uint64_t addr = it->offset;

            if (it->length == length)
                c.space_list.erase(it);
            else {
                it->offset += length;
                it->length -= length;
            }

            if (change_used)
                c.used = length;

            return addr;
        }
    }

    throw formatted_error("Could not allocate data address");
}

static void calc_tree_hash(btrfs_header& th, enum btrfs_csum_type csum_type) {
    switch (csum_type) {
        case btrfs_csum_type::crc32c:
            *(uint32_t*)th.csum = ~calc_crc32c(0xffffffff, (uint8_t*)&th.fsid, tree_size - (uint32_t)sizeof(th.csum));
            break;

        case btrfs_csum_type::xxhash:
            *(uint64_t*)th.csum = XXH64((uint8_t*)&th.fsid, tree_size - sizeof(th.csum), 0);
            break;

        case btrfs_csum_type::sha256:
            calc_sha256((uint8_t*)&th, &th.fsid, tree_size - sizeof(th.csum));
            break;

        case btrfs_csum_type::blake2:
            blake2b(&th, 32, &th.fsid, tree_size - sizeof(th.csum));
            break;

        default:
            break;
    }
}

void root::create_trees(root& extent_root, enum btrfs_csum_type csum_type) {
    uint32_t space_left, num_items;
    buffer_t buf(tree_size);

    memset(buf.data(), 0, tree_size);
    space_left = tree_size - (uint32_t)sizeof(btrfs_header);
    num_items = 0;

    auto& th = *(btrfs_header*)buf.data();
    th.fsid = fs_uuid;
    th.flags = BTRFS_HEADER_FLAG_MIXED_BACKREF | BTRFS_HEADER_FLAG_WRITTEN;
    th.chunk_tree_uuid = chunk_uuid;
    th.generation = 1;
    th.owner = id;
    th.level = 0;

    auto get_address = [this](root& extent_root, uint8_t level) {
        uint64_t addr;

        if (!old_addresses.empty()) {
            addr = old_addresses.front().first;

            if (level != old_addresses.front().second) { // change metadata level in extent tree
                if (auto f = extent_root.items.find(btrfs_key{addr, btrfs_key_type::METADATA_ITEM, old_addresses.front().second}); f != extent_root.items.end()) {
                    auto d = move(f->second);

                    extent_root.items.erase(f);
                    extent_root.items.emplace(make_pair(btrfs_key{addr, btrfs_key_type::METADATA_ITEM, level}, d));
                }
            }

            old_addresses.pop_front();
        } else {
            addr = allocate_metadata(id, extent_root, level);
            allocations_done = true;
        }

        addresses.emplace_back(addr, level);

        return addr;
    };

    {
        auto ln = (btrfs_item*)((uint8_t*)buf.data() + sizeof(btrfs_header));
        uint32_t data_off = tree_size - (uint32_t)sizeof(btrfs_header);

        for (const auto& i : items) {
            if (sizeof(btrfs_item) + i.second.size() > space_left) { // tree complete, add to list
                th.bytenr = get_address(extent_root, 0);
                th.nritems = num_items;

                calc_tree_hash(th, csum_type);

                trees.push_back(buf);
                metadata_size += tree_size;

                memset(buf.data(), 0, tree_size);

                th.fsid = fs_uuid;
                th.flags = BTRFS_HEADER_FLAG_MIXED_BACKREF | BTRFS_HEADER_FLAG_WRITTEN;
                th.chunk_tree_uuid = chunk_uuid;
                th.generation = 1;
                th.owner = id;

                space_left = data_off = tree_size - (uint32_t)sizeof(btrfs_header);
                num_items = 0;
                ln = (btrfs_item*)((uint8_t*)buf.data() + sizeof(btrfs_header));
            }

            if (sizeof(btrfs_item) + i.second.size() + sizeof(btrfs_header) > tree_size)
                throw formatted_error("Item too large for tree.");

            ln->key = i.first;
            ln->size = (uint32_t)i.second.size();

            if (!i.second.empty()) {
                data_off -= (uint32_t)i.second.size();
                memcpy((uint8_t*)buf.data() + sizeof(btrfs_header) + data_off, i.second.data(), i.second.size());
            }

            ln->offset = data_off;

            ln++;

            num_items++;
            space_left -= (uint32_t)(sizeof(btrfs_item) + i.second.size());
        }
    }

    if (num_items > 0 || items.size() == 0) { // flush remaining tree
        th.bytenr = get_address(extent_root, 0);
        th.nritems = num_items;

        calc_tree_hash(th, csum_type);

        trees.push_back(buf);
        metadata_size += tree_size;
    }

    level = 0;

    if (trees.size() == 1) { // no internal trees needed
        tree_addr = ((btrfs_header*)trees.back().data())->bytenr;
        return;
    }

    // create internal trees if necessary

    do {
        unsigned int trees_added = 0;

        level++;

        memset(buf.data(), 0, tree_size);

        auto& th = *(btrfs_header*)buf.data();
        th.fsid = fs_uuid;
        th.flags = BTRFS_HEADER_FLAG_MIXED_BACKREF | BTRFS_HEADER_FLAG_WRITTEN;
        th.chunk_tree_uuid = chunk_uuid;
        th.generation = 1;
        th.owner = id;
        th.level = level;

        num_items = 0;
        space_left = tree_size - (uint32_t)sizeof(btrfs_header);

        auto in = (btrfs_key_ptr*)((uint8_t*)buf.data() + sizeof(btrfs_header));

        for (const auto& t : trees) {
            auto th2 = (btrfs_header*)t.data();

            if (th2->level >= level)
                break;

            if (th2->level < level - 1)
                continue;

            if (sizeof(btrfs_key_ptr) > space_left) { // tree complete, add to list
                th.bytenr = get_address(extent_root, level);
                th.nritems = num_items;

                calc_tree_hash(th, csum_type);

                trees.push_back(buf);
                metadata_size += tree_size;

                memset(buf.data(), 0, tree_size);

                th.fsid = fs_uuid;
                th.flags = BTRFS_HEADER_FLAG_MIXED_BACKREF | BTRFS_HEADER_FLAG_WRITTEN;
                th.chunk_tree_uuid = chunk_uuid;
                th.generation = 1;
                th.owner = id;
                th.level = level;

                space_left = tree_size - (uint32_t)sizeof(btrfs_header);
                num_items = 0;
                in = (btrfs_key_ptr*)((uint8_t*)buf.data() + sizeof(btrfs_header));

                trees_added++;
            }

            auto ln = (btrfs_item*)((uint8_t*)t.data() + sizeof(btrfs_header));

            in->key = ln->key;
            in->blockptr = th2->bytenr;
            in->generation = 1;

            in++;

            num_items++;
            space_left -= (uint32_t)sizeof(btrfs_key_ptr);
        }

        if (num_items > 0) { // flush remaining tree
            th.bytenr = get_address(extent_root, level);
            th.nritems = num_items;

            calc_tree_hash(th, csum_type);

            trees.push_back(buf);
            metadata_size += tree_size;

            trees_added++;
        }

        if (trees_added == 1)
            break;
    } while (true);

    tree_addr = ((btrfs_header*)trees.back().data())->bytenr;
}

void root::write_trees(ntfs& dev) {
    for (const auto& t : trees) {
        auto& th = *(btrfs_header*)t.data();
        uint64_t addr = th.bytenr;
        bool found = false;

        for (const auto& c : chunks) {
            if (c.offset <= addr && c.offset + c.length >= addr + tree_size) {
                uint64_t physaddr = th.bytenr - c.offset + c.disk_start;

                // FIXME - handle DUP

                dev.write(physaddr, t.data(), t.size());

                found = true;
                break;
            }
        }

        if (!found)
            throw formatted_error("Could not find chunk containing address."); // FIXME - include number
    }
}

static void set_volume_label(btrfs_super_block& sb, ntfs& dev) {
    try {
        ntfs_file vol_file(dev, NTFS_VOLUME_INODE);

        auto vnw = vol_file.read(0, 0, ntfs_attribute::VOLUME_NAME);

        if (vnw.empty())
            return;

        auto vn = utf16_to_utf8(u16string_view((char16_t*)vnw.data(), vnw.size() / sizeof(char16_t)));

        if (vn.length() >= sb.label.size()) {
            vn = vn.substr(0, sb.label.size() - 1);

            // remove whole code point
            while (!vn.empty() && vn[vn.length() - 1] & 0x80) {
                vn.pop_back();
            }

            cerr << "Truncating volume label to \"" << vn << "\"" << endl;
        }

        // FIXME - check label doesn't contain slash or backslash

        if (vn.empty())
            return;

        memcpy(sb.label.data(), vn.data(), vn.length());
        sb.label[vn.length()] = 0;
    } catch (const exception& e) { // shouldn't be fatal
        cerr << "Error while setting volume label: " << e.what() << endl;
    }
}

static void write_superblocks(ntfs& dev, root& chunk_root, root& root_root,
                              btrfs_compression_type compression,
                              enum btrfs_csum_type csum_type) {
    uint32_t sector_size = 0x1000; // FIXME
    buffer_t buf((size_t)sector_align(sizeof(btrfs_super_block), sector_size));
    unsigned int i;
    uint32_t sys_chunk_size;
    uint64_t total_used;

    auto& sb = *(btrfs_super_block*)buf.data();

    memset(buf.data(), 0, buf.size());

    sys_chunk_size = 0;
    for (const auto& c : chunk_root.items) {
        if (c.first.type == btrfs_key_type::CHUNK_ITEM) {
            auto& ci = *(btrfs_chunk*)c.second.data();

            if (ci.type & BTRFS_BLOCK_GROUP_SYSTEM) {
                sys_chunk_size += sizeof(btrfs_key);
                sys_chunk_size += (uint32_t)c.second.size();
            }
        }
    }

    if (sys_chunk_size > sb.sys_chunk_array.size())
        throw formatted_error("System chunk list was too long ({} > {}).", sys_chunk_size, sb.sys_chunk_array.size());

    total_used = 0;

    for (const auto& c : chunks) {
        total_used += c.used;
    }

    sb.fsid = fs_uuid;
    sb.magic = BTRFS_MAGIC;
    sb.generation = 1;
    sb.root = root_root.tree_addr;
    sb.chunk_root = chunk_root.tree_addr;
    sb.total_bytes = device_size;
    sb.bytes_used = total_used;
    sb.root_dir_objectid = BTRFS_ROOT_TREE_DIR_OBJECTID;
    sb.num_devices = 1;
    sb.sectorsize = sector_size;
    sb.nodesize = tree_size;
    sb.__unused_leafsize = tree_size;
    sb.stripesize = sector_size;
    sb.sys_chunk_array_size = sys_chunk_size;
    sb.chunk_root_generation = 1;
    sb.incompat_flags = BTRFS_FEATURE_INCOMPAT_MIXED_BACKREF | BTRFS_FEATURE_INCOMPAT_BIG_METADATA | BTRFS_FEATURE_INCOMPAT_EXTENDED_IREF |
                        BTRFS_FEATURE_INCOMPAT_SKINNY_METADATA | BTRFS_FEATURE_INCOMPAT_NO_HOLES;
    sb.csum_type = csum_type;
    sb.root_level = root_root.level;
    sb.chunk_root_level = chunk_root.level;

    if (compression == btrfs_compression_type::lzo)
        sb.incompat_flags |= BTRFS_FEATURE_INCOMPAT_COMPRESS_LZO;
    else if (compression == btrfs_compression_type::zstd)
        sb.incompat_flags |= BTRFS_FEATURE_INCOMPAT_COMPRESS_ZSTD;

    set_volume_label(sb, dev);

    for (const auto& c : chunk_root.items) {
        if (c.first.type == btrfs_key_type::DEV_ITEM) {
            memcpy(&sb.dev_item, c.second.data(), sizeof(btrfs_dev_item));
            break;
        }
    }

    sb.uuid_tree_generation = 1;

    {
        uint8_t* ptr = sb.sys_chunk_array.data();

        for (const auto& c : chunk_root.items) {
            if (c.first.type == btrfs_key_type::CHUNK_ITEM) {
                auto& ci = *(btrfs_chunk*)c.second.data();

                if (ci.type & BTRFS_BLOCK_GROUP_SYSTEM) {
                    auto& key = *(btrfs_key*)ptr;

                    key = c.first;

                    ptr += sizeof(btrfs_key);

                    memcpy(ptr, c.second.data(), c.second.size());

                    ptr += c.second.size();
                }
            }
        }
    }

    i = 0;
    while (btrfs_superblock_addrs[i] != 0) {
        if (btrfs_superblock_addrs[i] > device_size - buf.size())
            return;

        sb.bytenr = btrfs_superblock_addrs[i];

        switch (csum_type) {
            case btrfs_csum_type::crc32c:
                *(uint32_t*)sb.csum = ~calc_crc32c(0xffffffff, (uint8_t*)&sb.fsid, sizeof(btrfs_super_block) - sizeof(sb.csum));
                break;

            case btrfs_csum_type::xxhash:
                *(uint64_t*)sb.csum = XXH64(&sb.fsid, sizeof(btrfs_super_block) - sizeof(sb.csum), 0);
                break;

            case btrfs_csum_type::sha256:
                calc_sha256((uint8_t*)&sb, &sb.fsid, sizeof(btrfs_super_block) - sizeof(sb.csum));
                break;

            case btrfs_csum_type::blake2:
                blake2b(&sb, 32, &sb.fsid, sizeof(btrfs_super_block) - sizeof(sb.csum));
                break;

            default:
                break;
        }

        dev.write(btrfs_superblock_addrs[i], buf.data(), buf.size());

        i++;
    }
}

static void add_dev_item(root& chunk_root) {
    btrfs_dev_item di;
    uint32_t sector_size = 0x1000; // FIXME - get from superblock

    memset(&di, 0, sizeof(btrfs_dev_item));
    di.devid = 1;
    di.total_bytes = device_size;
    //uint64_t bytes_used; // FIXME
    di.io_align = sector_size;
    di.io_width = sector_size;
    di.sector_size = sector_size;
    di.uuid = dev_uuid;
    di.fsid = fs_uuid;

    add_item(chunk_root, 1, btrfs_key_type::DEV_ITEM, 1, &di, sizeof(btrfs_dev_item));
}

static void add_to_root_root(const root& r, root& root_root) {
    btrfs_root_item ri;
    bool is_subvol = r.id == BTRFS_FS_TREE_OBJECTID || r.id >= 0x100;

    memset(&ri, 0, sizeof(btrfs_root_item));

    ri.inode.generation = 1;
    ri.inode.nbytes = tree_size;
    ri.inode.size = 3;
    ri.inode.nlink = 1;
    ri.inode.mode = __S_IFDIR | S_IRUSR | S_IWUSR | S_IXUSR | S_IRGRP | S_IXGRP | S_IROTH | S_IXOTH;

    if (is_subvol)
        ri.inode.flags |= BTRFS_INODE_ROOT_ITEM_INIT;

    ri.generation = 1;
    ri.root_dirid = is_subvol ? BTRFS_FIRST_FREE_OBJECTID : 0;
    ri.flags = r.readonly ? BTRFS_ROOT_SUBVOL_RDONLY : 0;
    ri.refs = 1;
    ri.generation_v2 = 1;

    if (r.id == image_subvol_id)
        ri.uuid = subvol_uuid;

    // bytenr, bytes_used, and level are set in update_root_root

    add_item(root_root, r.id, btrfs_key_type::ROOT_ITEM, 0, &ri, sizeof(btrfs_root_item));
}

static void update_root_root(root& root_root, enum btrfs_csum_type csum_type) {
    for (auto& t : root_root.trees) {
        auto& th = *(btrfs_header*)t.data();

        if (th.level > 0)
            return;

        auto ln = (btrfs_item*)((uint8_t*)t.data() + sizeof(btrfs_header));
        bool changed = true;

        for (unsigned int i = 0; i < th.nritems; i++) {
            if (ln[i].key.type == btrfs_key_type::ROOT_ITEM) {
                auto& ri = *(btrfs_root_item*)((uint8_t*)t.data() + sizeof(btrfs_header) + ln[i].offset);

                for (const auto& r : roots) {
                    if (r.id == ln[i].key.objectid) {
                        ri.bytenr = r.tree_addr;
                        ri.level = r.level;
                        ri.bytes_used = r.metadata_size;

                        changed = true;
                    }
                }
            }
        }

        if (changed)
            calc_tree_hash(th, csum_type);
    }
}

static void add_dev_stats(root& r) {
    uint64_t ds[5];

    memset(ds, 0, sizeof(ds));

    add_item(r, 0, btrfs_key_type::DEV_STATS, 1, &ds, sizeof(ds));
}

static btrfs_uuid generate_uuid(default_random_engine& gen) {
    btrfs_uuid uuid;
    uniform_int_distribution<unsigned int> dist(0,0xffffffff);

    for (unsigned int i = 0; i < 4; i++) {
        *(uint32_t*)&uuid.uuid[i * sizeof(uint32_t)] = dist(gen);
    }

    return uuid;
}

static void update_extent_root(root& extent_root, enum btrfs_csum_type csum_type) {
    for (auto& t : extent_root.trees) {
        auto& th = *(btrfs_header*)t.data();

        if (th.level > 0)
            return;

        auto ln = (btrfs_item*)((uint8_t*)t.data() + sizeof(btrfs_header));
        bool changed = true;

        for (unsigned int i = 0; i < th.nritems; i++) {
            if (ln[i].key.type == btrfs_key_type::BLOCK_GROUP_ITEM) {
                auto& bgi = *(btrfs_block_group_item*)((uint8_t*)t.data() + sizeof(btrfs_header) + ln[i].offset);

                for (const auto& c : chunks) {
                    if (c.offset == ln[i].key.objectid) {
                        bgi.used = c.used;

                        assert(bgi.used <= c.length);

                        changed = true;
                    }
                }
            }
        }

        if (changed)
            calc_tree_hash(th, csum_type);
    }
}

static void add_inode_ref(root& r, uint64_t inode, uint64_t parent, uint64_t index, string_view name) {
    if (r.items.count(btrfs_key{inode, btrfs_key_type::INODE_REF, parent}) != 0) { // collision, append to the end
        auto& old = r.items.at(btrfs_key{inode, btrfs_key_type::INODE_REF, parent});

        size_t irlen = sizeof(btrfs_inode_ref) + name.length();

        // FIXME - check if too long for tree, and create INODE_EXTREF instead

        old.resize(old.size() + irlen);

        auto& ir = *(btrfs_inode_ref*)((uint8_t*)old.data() + old.size() - irlen);

        ir.index = index;
        ir.name_len = (uint16_t)name.length();
        memcpy(&ir + 1, name.data(), name.length());

        return;
    }

    buffer_t buf(sizeof(btrfs_inode_ref) + name.length());
    auto& ir = *(btrfs_inode_ref*)buf.data();

    ir.index = index;
    ir.name_len = (uint16_t)name.length();
    memcpy(&ir + 1, name.data(), name.length());

    add_item_move(r, inode, btrfs_key_type::INODE_REF, parent, buf);
}

static void populate_fstree(root& r) {
    btrfs_inode_item ii;

    memset(&ii, 0, sizeof(btrfs_inode_item));

    ii.generation = 1;
    ii.transid = 1;
    ii.nlink = 1;
    ii.mode = __S_IFDIR | S_IRUSR | S_IWUSR | S_IXUSR | S_IRGRP | S_IXGRP | S_IROTH | S_IXOTH;
    ii.sequence = 1;

    add_item(r, BTRFS_FIRST_FREE_OBJECTID, btrfs_key_type::INODE_ITEM, 0, &ii, sizeof(btrfs_inode_item));

    add_inode_ref(r, BTRFS_FIRST_FREE_OBJECTID, BTRFS_FIRST_FREE_OBJECTID, 0, "..");
}

static void update_chunk_root(root& chunk_root, enum btrfs_csum_type csum_type) {
    for (auto& t : chunk_root.trees) {
        auto& th = *(btrfs_header*)t.data();

        if (th.level > 0)
            return;

        auto ln = (btrfs_item*)((uint8_t*)t.data() + sizeof(btrfs_header));

        for (unsigned int i = 0; i < th.nritems; i++) {
            if (ln[i].key.objectid == 1 && ln[i].key.type == btrfs_key_type::DEV_ITEM && ln[i].key.offset == 1) {
                auto& di = *(btrfs_dev_item*)((uint8_t*)t.data() + sizeof(btrfs_header) + ln[i].offset);

                di.bytes_used = 0;

                for (const auto& c : chunks) {
                    di.bytes_used += c.length;
                }

                calc_tree_hash(th, csum_type);

                auto& it = chunk_root.items.at(ln[i].key);
                auto& di2 = *(btrfs_dev_item*)it.data();

                di2.bytes_used = di.bytes_used;

                return;
            }
        }
    }
}

static root& add_image_subvol(root& root_root, root& fstree_root) {
    static const char subvol_name[] = "image";

    roots.emplace_back(image_subvol_id);
    root& r = roots.back();

    r.readonly = true;

    // add ROOT_REF and ROOT_BACKREF

    {
        buffer_t buf(sizeof(btrfs_root_ref) + sizeof(subvol_name) - 1);
        auto& rr = *(btrfs_root_ref*)buf.data();

        rr.dirid = BTRFS_FIRST_FREE_OBJECTID;
        rr.sequence = 2;
        rr.name_len = sizeof(subvol_name) - 1;
        memcpy(&rr + 1, subvol_name, sizeof(subvol_name) - 1);

        add_item(root_root, BTRFS_FS_TREE_OBJECTID, btrfs_key_type::ROOT_REF, image_subvol_id, buf);
        add_item_move(root_root, image_subvol_id, btrfs_key_type::ROOT_BACKREF, BTRFS_FS_TREE_OBJECTID, buf);
    }

    // add DIR_ITEM and DIR_INDEX

    {
        buffer_t buf(sizeof(btrfs_dir_item) + sizeof(subvol_name) - 1);
        auto& di = *(btrfs_dir_item*)buf.data();
        auto* name = (char*)&di + sizeof(btrfs_dir_item);

        di.location.objectid = image_subvol_id;
        di.location.type = btrfs_key_type::ROOT_ITEM;
        di.location.offset = 0xffffffffffffffff;
        di.transid = 1;
        di.data_len = 0;
        di.name_len = sizeof(subvol_name) - 1;
        di.type = btrfs_dir_item_type::dir;
        memcpy(name, subvol_name, sizeof(subvol_name) - 1);

        auto hash = calc_crc32c(0xfffffffe, (const uint8_t*)subvol_name, sizeof(subvol_name) - 1);

        add_item(fstree_root, BTRFS_FIRST_FREE_OBJECTID, btrfs_key_type::DIR_ITEM, hash, buf);
        add_item_move(fstree_root, BTRFS_FIRST_FREE_OBJECTID, btrfs_key_type::DIR_INDEX, 2, buf);
    }

    // increase size in parent dir
    if (fstree_root.dir_size.count(BTRFS_FIRST_FREE_OBJECTID) == 0)
        fstree_root.dir_size[BTRFS_FIRST_FREE_OBJECTID] = (sizeof(subvol_name) - 1) * 2;
    else
        fstree_root.dir_size.at(BTRFS_FIRST_FREE_OBJECTID) += (sizeof(subvol_name) - 1) * 2;

    populate_fstree(r);

    return r;
}

static void create_image(root& r, ntfs& dev, const runs_t& runs, uint64_t inode, bool nocsum) {
    btrfs_inode_item ii;
    uint64_t cluster_size = (uint64_t)dev.boot_sector->BytesPerSector * (uint64_t)dev.boot_sector->SectorsPerCluster;

    // add INODE_ITEM

    memset(&ii, 0, sizeof(btrfs_inode_item));

    ii.generation = 1;
    ii.transid = 1;
    ii.size = orig_device_size;
    ii.nlink = 1;
    ii.mode = __S_IFREG | S_IRUSR | S_IWUSR;
    ii.sequence = 1;

    if (nocsum)
        ii.flags = BTRFS_INODE_NODATACOW | BTRFS_INODE_NODATASUM;

    // FIXME - use current time for the following
//     btrfs_timespec atime;
//     btrfs_timespec ctime;
//     btrfs_timespec mtime;
//     btrfs_timespec otime;

    for (const auto& rs : runs) {
        for (const auto& run : rs.second) {
            if (!run.relocated && !run.not_in_img)
                ii.nbytes += run.length * cluster_size;
        }
    }

    add_item(r, inode, btrfs_key_type::INODE_ITEM, 0, &ii, sizeof(btrfs_inode_item));

    // add DIR_ITEM and DIR_INDEX

    {
        buffer_t buf(sizeof(btrfs_dir_item) + sizeof(image_filename) - 1);
        auto& di = *(btrfs_dir_item*)buf.data();
        auto* name = (char*)&di + sizeof(btrfs_dir_item);

        di.location.objectid = inode;
        di.location.type = btrfs_key_type::INODE_ITEM;
        di.location.offset = 0;
        di.transid = 1;
        di.data_len = 0;
        di.name_len = sizeof(image_filename) - 1;
        di.type = btrfs_dir_item_type::reg_file;
        memcpy(name, image_filename, sizeof(image_filename) - 1);

        auto hash = calc_crc32c(0xfffffffe, (const uint8_t*)image_filename, sizeof(image_filename) - 1);

        add_item(r, BTRFS_FIRST_FREE_OBJECTID, btrfs_key_type::DIR_ITEM, hash, buf);
        add_item_move(r, BTRFS_FIRST_FREE_OBJECTID, btrfs_key_type::DIR_INDEX, 2, buf);
    }

    // add INODE_REF

    add_inode_ref(r, inode, BTRFS_FIRST_FREE_OBJECTID, 2, image_filename);

    // increase size in parent dir

    for (auto& it : r.items) {
        if (it.first.objectid == BTRFS_FIRST_FREE_OBJECTID && it.first.type == btrfs_key_type::INODE_ITEM) {
            auto& ii2 = *(btrfs_inode_item*)it.second.data();

            ii2.size += (sizeof(image_filename) - 1) * 2;
            break;
        }
    }

    // add extents

    buffer_t buf(sizeof(btrfs_file_extent_item));
    auto& ed = *(btrfs_file_extent_item*)buf.data();

    ed.generation = 1;
    ed.compression = btrfs_compression_type::none;
    ed.encryption = 0;
    ed.other_encoding = 0;
    ed.type = btrfs_file_extent_item_type::reg;

    for (const auto& rs : runs) {
        for (const auto& run : rs.second) {
            uint64_t addr;

            if (run.relocated || run.not_in_img)
                continue;

            ed.ram_bytes = ed.disk_num_bytes = ed.num_bytes = run.length * cluster_size;

            addr = run.offset * cluster_size;

            if (run.inode == dummy_inode) {
                for (const auto& reloc : relocs) {
                    if (reloc.old_start == run.offset) {
                        ed.disk_bytenr = (reloc.new_start * cluster_size) + chunk_virt_offset;
                        break;
                    }
                }
            } else
                ed.disk_bytenr = addr + chunk_virt_offset;

            ed.offset = 0;

            add_item(r, inode, btrfs_key_type::EXTENT_DATA, addr, buf);

            data_size += ed.disk_num_bytes;
        }
    }
}

template<typename T>
static void parse_bitmap(const buffer_t& bmpdata, list<T>& runs) {
    uint64_t run_start = 0, pos = 0;
    bool set = false;
    string_view bdsv{(char*)bmpdata.data(), bmpdata.size()};

    // FIXME - by 64-bits if 64-bit processor (use typedef for uint64_t/uint32_t?)

    while (bdsv.size() >= sizeof(uint32_t)) {
        auto v = *(uint32_t*)bdsv.data();

        if ((!set && v == 0) || (set && v == 0xffffffff)) {
            pos += sizeof(uint32_t) * 8;
            bdsv = bdsv.substr(sizeof(uint32_t));
            continue;
        }

        if (!set && v == 0xffffffff) {
            run_start = pos;
            set = true;
            pos += sizeof(uint32_t) * 8;
        } else if (set && v == 0) {
            if (pos != run_start)
                runs.emplace_back(run_start, pos - run_start);

            set = false;
            pos += sizeof(uint32_t) * 8;
        } else {
            for (unsigned int i = 0; i < sizeof(uint32_t) * 8; i++) {
                if (v & 1) {
                    if (!set) {
                        run_start = pos;
                        set = true;
                    }
                } else {
                    if (set) {
                        if (pos != run_start)
                            runs.emplace_back(run_start, pos - run_start);

                        set = false;
                    }
                }

                v >>= 1;
                pos++;
            }
        }

        bdsv = bdsv.substr(sizeof(uint32_t));
    }

    while (!bdsv.empty()) {
        auto v = *(uint8_t*)bdsv.data();

        if ((!set && v == 0) || (set && v == 0xff)) {
            pos++;
            bdsv = bdsv.substr(1);
            continue;
        }

        if (!set && v == 0xff) {
            run_start = pos;
            set = true;
            pos += 8;
        } else if (set && v == 0) {
            if (pos != run_start)
                runs.emplace_back(run_start, pos - run_start);

            set = false;
            pos += 8;
        } else {
            for (unsigned int i = 0; i < 8; i++) {
                if (v & 1) {
                    if (!set) {
                        run_start = pos;
                        set = true;
                    }
                } else {
                    if (set) {
                        if (pos != run_start)
                            runs.emplace_back(run_start, pos - run_start);

                        set = false;
                    }
                }

                v >>= 1;
                pos++;
            }
        }

        bdsv = bdsv.substr(1);
    }

    if (set && run_start != pos)
        runs.emplace_back(run_start, pos - run_start);

    // FIXME - remove any bits after end of volume
}

static void parse_data_bitmap(ntfs& dev, const buffer_t& bmpdata, runs_t& runs) {
    uint64_t run_start = 0, pos = 0;
    bool set = false;
    string_view bdsv{(char*)bmpdata.data(), bmpdata.size()};

    uint64_t clusters_per_chunk = data_chunk_size / ((uint64_t)dev.boot_sector->BytesPerSector * (uint64_t)dev.boot_sector->SectorsPerCluster);

    // FIXME - by 64-bits if 64-bit processor (use typedef for uint64_t/uint32_t?)

    auto add_run = [&]() {
        while (true) {
            uint64_t chunk = run_start / clusters_per_chunk;

            auto& r = runs[chunk];

            if (pos / clusters_per_chunk != chunk) {
                uint64_t len = clusters_per_chunk - (run_start % clusters_per_chunk);

                r.emplace_back(run_start, len);
                run_start += len;

                if (pos == run_start)
                    break;
            } else {
                r.emplace_back(run_start, pos - run_start);
                break;
            }
        }
    };

    while (bdsv.size() >= sizeof(uint32_t)) {
        auto v = *(uint32_t*)bdsv.data();

        if ((!set && v == 0) || (set && v == 0xffffffff)) {
            pos += sizeof(uint32_t) * 8;
            bdsv = bdsv.substr(sizeof(uint32_t));
            continue;
        }

        if (!set && v == 0xffffffff) {
            run_start = pos;
            set = true;
            pos += sizeof(uint32_t) * 8;
        } else if (set && v == 0) {
            if (pos != run_start)
                add_run();

            set = false;
            pos += sizeof(uint32_t) * 8;
        } else {
            for (unsigned int i = 0; i < sizeof(uint32_t) * 8; i++) {
                if (v & 1) {
                    if (!set) {
                        run_start = pos;
                        set = true;
                    }
                } else {
                    if (set) {
                        if (pos != run_start)
                            add_run();

                        set = false;
                    }
                }

                v >>= 1;
                pos++;
            }
        }

        bdsv = bdsv.substr(sizeof(uint32_t));
    }

    while (!bdsv.empty()) {
        auto v = *(uint8_t*)bdsv.data();

        if ((!set && v == 0) || (set && v == 0xff)) {
            pos++;
            bdsv = bdsv.substr(1);
            continue;
        }

        if (!set && v == 0xff) {
            run_start = pos;
            set = true;
            pos += 8;
        } else if (set && v == 0) {
            if (pos != run_start)
                add_run();

            set = false;
            pos += 8;
        } else {
            for (unsigned int i = 0; i < 8; i++) {
                if (v & 1) {
                    if (!set) {
                        run_start = pos;
                        set = true;
                    }
                } else {
                    if (set) {
                        if (pos != run_start)
                            add_run();

                        set = false;
                    }
                }

                v >>= 1;
                pos++;
            }
        }

        bdsv = bdsv.substr(1);
    }

    if (set && run_start != pos)
        add_run();

    // FIXME - remove any bits after end of volume
}

static btrfs_timespec win_time_to_unix(int64_t time) {
    uint64_t l = (uint64_t)time - 116444736000000000ULL;
    btrfs_timespec bt;

    bt.sec = l / 10000000;
    bt.nsec = (uint32_t)((l % 10000000) * 100);

    return bt;
}

static void link_inode(root& r, uint64_t inode, uint64_t dir, string_view name,
                       btrfs_dir_item_type type) {
    uint64_t seq;

    // add DIR_ITEM and DIR_INDEX

    if (r.dir_seqs.count(dir) == 0)
        r.dir_seqs[dir] = 2;

    seq = r.dir_seqs.at(dir);

    {
        buffer_t buf(sizeof(btrfs_dir_item) + name.length());

        auto& di = *(btrfs_dir_item*)buf.data();
        auto* di_name = (char*)&di + sizeof(btrfs_dir_item);

        di.location.objectid = inode;
        di.location.type = btrfs_key_type::INODE_ITEM;
        di.location.offset = 0;
        di.transid = 1;
        di.data_len = 0;
        di.name_len = (uint16_t)name.length();
        di.type = type;
        memcpy(di_name, name.data(), name.length());

        auto hash = calc_crc32c(0xfffffffe, (const uint8_t*)name.data(), (uint32_t)name.length());

        if (r.items.count(btrfs_key{dir, btrfs_key_type::DIR_ITEM, hash}) == 0)
            add_item(r, dir, btrfs_key_type::DIR_ITEM, hash, buf);
        else { // hash collision
            auto& ent = r.items.at(btrfs_key{dir, btrfs_key_type::DIR_ITEM, hash});

            if (!ent.empty()) {
                ent.resize(ent.size() + buf.size());
                memcpy(ent.data() + ent.size() - buf.size(), &di, buf.size());
            } else {
                ent.resize(buf.size());
                memcpy(ent.data(), &di, buf.size());
            }
        }

        add_item_move(r, dir, btrfs_key_type::DIR_INDEX, seq, buf);
    }

    // add INODE_REF

    add_inode_ref(r, inode, dir, seq, name);

    // increase size in parent dir

    if (r.dir_size.count(dir) == 0)
        r.dir_size[dir] = name.length() * 2;
    else
        r.dir_size.at(dir) += name.length() * 2;

    r.dir_seqs[dir]++;
}

static bool split_runs(const ntfs& dev, runs_t& runs, uint64_t offset, uint64_t length, uint64_t inode, uint64_t file_offset) {
    uint64_t clusters_per_chunk = data_chunk_size / ((uint64_t)dev.boot_sector->BytesPerSector * (uint64_t)dev.boot_sector->SectorsPerCluster);
    bool ret = false;

    while (true) {
        uint64_t chunk = offset / clusters_per_chunk;
        uint64_t length2 = min(length, clusters_per_chunk - (offset % clusters_per_chunk));

        if (runs.count(chunk) != 0) {
            auto& rl = runs[chunk];

            for (auto it = rl.begin(); it != rl.end(); it++) {
                auto& r = *it;

                if (r.offset > offset + length2)
                    break;

                if (offset + length2 > r.offset && offset < r.offset + r.length) {
                    if (offset >= r.offset && offset + length2 <= r.offset + r.length) { // cut out middle
                        if (offset > r.offset)
                            rl.emplace(it, r.offset, offset - r.offset);

                        rl.emplace(it, offset, length2, inode, file_offset, r.relocated);

                        if (offset + length2 < r.offset + r.length) {
                            r.length = r.offset + r.length - offset - length2;
                            r.offset = offset + length2;
                        } else
                            rl.erase(it);

                        ret = true;
                        break;
                    }

                    throw formatted_error("Error assigning space to file. This can occur if the space bitmap has become corrupted. Run chkdsk and try again.");
                }
            }
        }

        if (length2 == length)
            return ret;

        offset += length2;
        length -= length2;
    }
}

static void process_mappings(const ntfs& dev, uint64_t inode, list<mapping>& mappings, runs_t& runs) {
    uint64_t cluster_size = (uint64_t)dev.boot_sector->BytesPerSector * (uint64_t)dev.boot_sector->SectorsPerCluster;
    uint64_t clusters_per_chunk = data_chunk_size / cluster_size;
    list<mapping> mappings2;

    // avoid chunk boundaries

    for (const auto& m : mappings) {
        if (m.lcn == 0) // sparse
            continue;

        uint64_t chunk_start = m.lcn / clusters_per_chunk;
        uint64_t chunk_end = ((m.lcn + m.length) - 1) / clusters_per_chunk;

        if (chunk_end > chunk_start) {
            uint64_t start = m.lcn, vcn = m.vcn;

            do {
                uint64_t end = min((((start / clusters_per_chunk) + 1) * clusters_per_chunk), m.lcn + m.length);

                if (end == start)
                    break;

                mappings2.emplace_back(start, vcn, end - start);

                vcn += end - start;
                start = end;
            } while (true);
        } else
            mappings2.emplace_back(m.lcn, m.vcn, m.length);
    }

    mappings.clear();
    mappings.splice(mappings.begin(), mappings2);

    // change to avoid superblocks

    for (auto& r : relocs) {
        for (auto it = mappings.begin(); it != mappings.end(); it++) {
            auto& m = *it;

            if (m.lcn + m.length > r.old_start && m.lcn < r.old_start + r.length) {
                if (m.lcn >= r.old_start && m.lcn + m.length <= r.old_start + r.length) { // change whole mapping
                    if (r.old_start < m.lcn) { // reloc starts before mapping
                        for (auto& rs : runs) { // FIXME - optimize
                            for (auto it2 = rs.second.begin(); it2 != rs.second.end(); it2++) {
                                auto& r2 = *it2;

                                if (r2.offset == r.old_start) {
                                    rs.second.emplace(it2, r2.offset, m.lcn - r2.offset, dummy_inode);

                                    r2.length -= m.lcn - r2.offset;
                                    r2.offset = m.lcn;
                                }

                                if (r2.offset == r.new_start) {
                                    rs.second.emplace(it2, r2.offset, m.lcn - r.old_start, 0, 0, true);

                                    r2.offset += m.lcn - r.old_start;
                                    r2.length -= m.lcn - r.old_start;
                                }
                            }
                        }

                        relocs.emplace_back(r.old_start, m.lcn - r.old_start, r.new_start);

                        r.length -= m.lcn - r.old_start;
                        r.new_start += m.lcn - r.old_start;
                        r.old_start = m.lcn;
                    }

                    if (r.old_start + r.length > m.lcn + m.length) { // reloc goes beyond end of mapping
                        relocs.emplace_back(m.lcn + m.length, r.old_start + r.length - m.lcn - m.length,
                                            r.new_start + m.lcn + m.length - r.old_start);

                        r.length = m.lcn + m.length - r.old_start;

                        for (auto& rs : runs) { // FIXME - optimize
                            for (auto it2 = rs.second.begin(); it2 != rs.second.end(); it2++) {
                                auto& r2 = *it2;

                                if (r2.offset == r.old_start) {
                                    rs.second.emplace(it2, r.old_start, m.lcn + m.length - r.old_start, dummy_inode);

                                    r2.length -= m.lcn + m.length - r2.offset;
                                    r2.offset = m.lcn + m.length;
                                }

                                if (r2.offset == r.new_start) {
                                    rs.second.emplace(it2, r2.offset, m.lcn + m.length - r.old_start, 0, 0, true);

                                    r2.offset += m.lcn + m.length - r.old_start;
                                    r2.length -= m.lcn + m.length - r.old_start;
                                }
                            }
                        }
                    }

                    m.lcn -= r.old_start;
                    m.lcn += r.new_start;
                } else if (m.lcn <= r.old_start && m.lcn + m.length >= r.old_start + r.length) { // change middle
                    if (m.lcn < r.old_start) {
                        mappings.emplace(it, m.lcn, m.vcn, r.old_start - m.lcn);
                        m.vcn += r.old_start - m.lcn;
                        m.length -= r.old_start - m.lcn;
                        m.lcn = r.old_start;
                    }

                    if (m.lcn + m.length > r.old_start + r.length) {
                        mappings.emplace(it, r.new_start, m.vcn, r.length);

                        m.lcn = r.old_start + r.length;
                        m.length -= r.length;
                        m.vcn += r.length;
                    } else {
                        m.lcn -= r.old_start;
                        m.lcn += r.new_start;
                    }
                } else if (m.lcn < r.old_start && m.lcn + m.length <= r.old_start + r.length) { // change end
                    mappings.emplace(it, m.lcn, m.vcn, r.old_start - m.lcn);

                    m.vcn += r.old_start - m.lcn;
                    m.length -= r.old_start - m.lcn;
                    m.lcn = r.new_start;

                    if (r.length > m.length) {
                        relocs.emplace_back(r.old_start + m.length, r.length - m.length, r.new_start + m.length);

                        r.length = m.length;

                        for (auto& rs : runs) { // FIXME - optimize
                            bool found = false;

                            for (auto it2 = rs.second.begin(); it2 != rs.second.end(); it2++) {
                                auto& r2 = *it2;

                                if (r2.offset == r.old_start) {
                                    rs.second.emplace(it2, r2.offset, m.length, dummy_inode);

                                    r2.offset += m.length;
                                    r2.length -= m.length;

                                    found = true;
                                    break;
                                }
                            }

                            if (found)
                                break;
                        }
                    }
                } else if (m.lcn > r.old_start && m.lcn + m.length > r.old_start + r.length) { // change beginning
                    auto orig_r = r;

                    if (r.old_start < m.lcn) {
                        for (auto& rs : runs) { // FIXME - optimize
                            for (auto it2 = rs.second.begin(); it2 != rs.second.end(); it2++) {
                                auto& r2 = *it2;

                                if (r2.offset == r.old_start) {
                                    rs.second.emplace(it2, r2.offset, m.lcn - r2.offset, dummy_inode);

                                    r2.length -= m.lcn - r2.offset;
                                    r2.offset = m.lcn;
                                }

                                if (r2.offset == r.new_start) {
                                    rs.second.emplace(it2, r2.offset, m.lcn - r.old_start, 0, 0, true);

                                    r2.offset += m.lcn - r.old_start;
                                    r2.length -= m.lcn - r.old_start;
                                }
                            }
                        }

                        relocs.emplace_back(m.lcn, r.old_start + r.length - m.lcn, r.new_start + m.lcn - r.old_start);

                        r.length = m.lcn - r.old_start;
                    }

                    mappings.emplace(it, m.lcn - orig_r.old_start + orig_r.new_start, m.vcn, orig_r.old_start + orig_r.length - m.lcn);

                    m.vcn += orig_r.old_start + orig_r.length - m.lcn;
                    m.length -= orig_r.old_start + orig_r.length - m.lcn;
                    m.lcn = orig_r.old_start + orig_r.length;
                }
            }
        }
    }

    for (const auto& m : mappings) {
        split_runs(dev, runs, m.lcn, m.length, inode, m.vcn);
    }
}

static void set_xattr(root& r, uint64_t inode, string_view name, uint32_t hash, const buffer_t& data) {
    buffer_t buf(sizeof(btrfs_dir_item) + name.size() + data.size());
    auto& di = *(btrfs_dir_item*)buf.data();
    auto* di_name = (char*)&di + sizeof(btrfs_dir_item);

    di.location.objectid = di.location.offset = 0;
    di.location.type = (btrfs_key_type)0;
    di.transid = 1;
    di.data_len = (uint16_t)data.size();
    di.name_len = (uint16_t)name.size();
    di.type = btrfs_dir_item_type::xattr;
    memcpy(di_name, name.data(), name.size());
    memcpy(di_name + name.size(), data.data(), data.size());

    add_item_move(r, inode, btrfs_key_type::XATTR_ITEM, hash, buf);
}

static void clear_line() {
#ifdef _WIN32
    CONSOLE_SCREEN_BUFFER_INFO csbi;
    HANDLE console = GetStdHandle(STD_OUTPUT_HANDLE);

    // FIXME - flickers on Windows?

    if (GetConsoleScreenBufferInfo(GetStdHandle(STD_OUTPUT_HANDLE), &csbi)) {
        DWORD written;

        SetConsoleCursorPosition(console, { 0, csbi.dwCursorPosition.Y });

        u16string spaces(csbi.dwSize.X, u' ');

        WriteConsoleW(console, spaces.data(), (DWORD)spaces.length(), &written, nullptr);

        SetConsoleCursorPosition(console, { 0, csbi.dwCursorPosition.Y });
    }
#else
    print("\33[2K");
    fflush(stdout);
#endif
}

static bool string_eq_ci(string_view s1, string_view s2) {
    if (s1.length() != s2.length())
        return false;

    auto c1 = &s1[0];
    auto c2 = &s2[0];

    for (size_t i = 0; i < s1.length(); i++) {
        auto c1a = *c1;
        auto c2a = *c2;

        if (c1a >= 'A' && c1a <= 'Z')
            c1a = c1a - 'A' + 'a';

        if (c2a >= 'A' && c2a <= 'Z')
            c2a = c2a - 'A' + 'a';

        if (c1a != c2a)
            return false;

        c1++;
        c2++;
    }

    return true;
}

static void fix_truncated_utf8(string& s) {
    if (!((uint8_t)s.back() & 0x80)) // one-byte sequence
        return;

    if (((uint8_t)s.back() & 0xC0) == 0xC0) { // first byte of CP, nothing following
        s.pop_back();
        return;
    }

    if (((uint8_t)s[s.length() - 2] & 0xE0) == 0xD0) // full two-byte sequence
        return;

    if (((uint8_t)s[s.length() - 2] & 0xE0) == 0xE0) { // three- or four-byte CP, two bytes
        s.pop_back();
        s.pop_back();
        return;
    }

    if (((uint8_t)s[s.length() - 3] & 0xF0) == 0xE0) // full three-byte sequence
        return;

    if (((uint8_t)s[s.length() - 3] & 0xF0) == 0xF0) { // four-byte CP, three bytes
        s.pop_back();
        s.pop_back();
        s.pop_back();
        return;
    }
}

static void add_inode(root& r, uint64_t inode, uint64_t ntfs_inode, bool& is_dir, runs_t& runs,
                      ntfs_file& secure, ntfs& dev, const list<uint64_t>& skiplist,
                      btrfs_compression_type opt_compression, bool nocsum) {
    btrfs_inode_item ii;
    uint64_t file_size = 0;
    list<mapping> mappings, wof_mappings;
    vector<tuple<uint64_t, string>> links;
    buffer_t standard_info, sd, reparse_point, inline_data;
    string symlink;
    uint32_t atts;
    bool atts_set = false;
    map<string, tuple<uint32_t, buffer_t>> xattrs;
    string filename;
    buffer_t wof_compressed_data;
    uint32_t cluster_size = dev.boot_sector->BytesPerSector * dev.boot_sector->SectorsPerCluster;
    bool processed_data = false, processed_wof_data = false, skipping = false;
    uint16_t compression_unit = 0;
    uint64_t vdl, wof_vdl;
    vector<string> warnings;
    map<string, buffer_t> eas;

    static const uint32_t sector_size = 0x1000; // FIXME

    ntfs_file f(dev, ntfs_inode);

    if (f.file_record->BaseFileRecordSegment.SegmentNumber != 0)
        return;

    is_dir = f.is_directory();

    auto add_warning = [&]<typename... Args>(format_string<Args...> s, Args&&... args) {
        if (filename.empty())
            filename = f.get_filename();

        warnings.emplace_back(filename + ": " + format(s, forward<Args>(args)...));
    };

    f.loop_through_atts([&](const ATTRIBUTE_RECORD_HEADER& att, string_view res_data, u16string_view name) -> bool {
        switch (att.TypeCode) {
            case ntfs_attribute::STANDARD_INFORMATION:
                if (att.FormCode == NTFS_ATTRIBUTE_FORM::NONRESIDENT_FORM)
                    throw formatted_error("Error - STANDARD_INFORMATION is non-resident"); // FIXME - can this happen?

                standard_info.resize(res_data.length());
                memcpy(standard_info.data(), res_data.data(), res_data.length());
            break;

            case ntfs_attribute::DATA:
                if (name.empty()) { // main file data
                    if (att.Flags & ATTRIBUTE_FLAG_ENCRYPTED) {
                        clear_line();

                        if (filename.empty())
                            filename = f.get_filename();

                        print(stderr, "Skipping encrypted inode {:x} ({})\n", inode - inode_offset, filename);
                        skipping = true;
                        return true;
                    }

                    if (att.FormCode == NTFS_ATTRIBUTE_FORM::RESIDENT_FORM && !processed_data) {
                        file_size = vdl = att.Form.Resident.ValueLength;

                        inline_data.resize(res_data.size());
                        memcpy(inline_data.data(), res_data.data(), res_data.size());
                    } else {
                        if (!processed_data) {
                            file_size = att.Form.Nonresident.FileSize;
                            compression_unit = att.Form.Nonresident.CompressionUnit;
                            vdl = att.Form.Nonresident.ValidDataLength;

                            if (!(att.Flags & ATTRIBUTE_FLAG_COMPRESSION_MASK))
                                compression_unit = 0;
                        }

                        list<mapping> mappings2;
                        uint64_t last_vcn;

                        if (mappings.empty())
                            last_vcn = 0;
                        else
                            last_vcn = mappings.back().vcn + mappings.back().length;

                        if (last_vcn < att.Form.Nonresident.LowestVcn)
                            mappings.emplace_back(0, last_vcn, att.Form.Nonresident.LowestVcn - last_vcn);

                        read_nonresident_mappings(att, mappings2, cluster_size, vdl);

                        mappings.splice(mappings.end(), mappings2);
                    }

                    processed_data = true;
                } else { // ADS
                    static const char xattr_prefix[] = "user.";

                    auto ads_name = utf16_to_utf8(name);
                    auto max_xattr_size = (uint32_t)(tree_size - sizeof(btrfs_header) - sizeof(btrfs_item) - sizeof(btrfs_dir_item) - ads_name.length() - (sizeof(xattr_prefix) - 1));

                    // FIXME - check xattr_name not reserved

                    if (att.Flags & ATTRIBUTE_FLAG_ENCRYPTED) {
                        add_warning("Skipping encrypted ADS :{}", ads_name);
                        break;
                    }

                    if (att.Flags & ATTRIBUTE_FLAG_COMPRESSION_MASK) {
                        add_warning("Skipping compressed ADS :{}", ads_name); // FIXME
                        break;
                    }

                    auto name2 = xattr_prefix + ads_name;

                    if (name2.size() > 255) {
                        add_warning("Skipping ADS :{} as name too long", ads_name);
                        break;
                    }

                    uint32_t hash = calc_crc32c(0xfffffffe, (const uint8_t*)name2.data(), (uint32_t)name2.length());

                    if (att.FormCode == NTFS_ATTRIBUTE_FORM::RESIDENT_FORM && (ads_name != "WofCompressedData" || !processed_wof_data)) {
                        if (ads_name == "WofCompressedData") {
                            wof_compressed_data.resize(res_data.length());
                            memcpy(wof_compressed_data.data(), res_data.data(), res_data.length());
                        } else {
                            if (att.Form.Resident.ValueLength > max_xattr_size) {
                                add_warning("Skipping overly large ADS :{} ({} > {})", ads_name, att.Form.Resident.ValueLength, max_xattr_size);
                                break;
                            }

                            buffer_t buf(res_data.size());
                            memcpy(buf.data(), res_data.data(), res_data.size());

                            xattrs.emplace(name2, make_pair(hash, buf));
                        }
                    } else {
                        if (att.Form.Nonresident.FileSize > max_xattr_size && ads_name != "WofCompressedData") {
                            add_warning("Skipping overly large ADS :{} ({} > {})", ads_name, att.Form.Nonresident.FileSize, max_xattr_size);
                            break;
                        }

                        if (ads_name == "WofCompressedData") {
                            if (!processed_wof_data) {
                                wof_compressed_data.resize(att.Form.Nonresident.FileSize);
                                wof_vdl = att.Form.Nonresident.ValidDataLength;
                            }

                            list<mapping> mappings2;
                            uint64_t last_vcn;

                            if (wof_mappings.empty())
                                last_vcn = 0;
                            else
                                last_vcn = wof_mappings.back().vcn + wof_mappings.back().length;

                            if (last_vcn < att.Form.Nonresident.LowestVcn)
                                wof_mappings.emplace_back(0, last_vcn, att.Form.Nonresident.LowestVcn - last_vcn);

                            read_nonresident_mappings(att, mappings2, cluster_size, wof_vdl);

                            wof_mappings.splice(wof_mappings.end(), mappings2);

                            processed_wof_data = true;
                        } else {
                            list<mapping> ads_mappings;

                            read_nonresident_mappings(att, ads_mappings, cluster_size, att.Form.Nonresident.ValidDataLength);

                            buffer_t ads_data((size_t)sector_align(att.Form.Nonresident.FileSize, cluster_size));
                            memset(ads_data.data(), 0, ads_data.size());

                            for (const auto& m : ads_mappings) {
                                if (m.lcn == 0) // sparse
                                    continue;

                                if (m.vcn + m.length > ads_data.size() / cluster_size)
                                    throw formatted_error("ADS mappings went beyond end of buffer");

                                dev.read(m.lcn * cluster_size, ads_data.data() + (m.vcn * cluster_size),
                                         (size_t)(m.length * cluster_size));
                            }

                            ads_data.resize((size_t)att.Form.Nonresident.FileSize);

                            xattrs.emplace(name2, make_pair(hash, ads_data));
                        }
                    }
                }
            break;

            case ntfs_attribute::FILE_NAME: {
                if (att.FormCode == NTFS_ATTRIBUTE_FORM::NONRESIDENT_FORM)
                    throw formatted_error("Error - FILE_NAME is non-resident"); // FIXME - can this happen?

                if (att.Form.Resident.ValueLength < offsetof(FILE_NAME, FileName[0]))
                    throw formatted_error("FILE_NAME was truncated");

                auto fn = reinterpret_cast<const FILE_NAME*>(res_data.data());

                if (fn->Namespace != file_name_type::DOS) {
                    if (att.Form.Resident.ValueLength < offsetof(FILE_NAME, FileName[0]) + (fn->FileNameLength * sizeof(char16_t)))
                        throw formatted_error("FILE_NAME was truncated");

                    auto name2 = utf16_to_utf8(u16string_view((char16_t*)fn->FileName, fn->FileNameLength));

                    if (name2.length() > 255) {
                        // FIXME - make sure no collision with existing file

                        name2 = name2.substr(0, 255);
                        fix_truncated_utf8(name2);

                        add_warning("Name was too long, truncating to {}.", name2);
                    }

                    uint64_t parent = fn->Parent.SegmentNumber;

                    if (!is_dir || links.empty()) {
                        bool skip = false;

                        for (auto n : skiplist) {
                            if (n == parent) {
                                skip = true;
                                break;
                            }
                        }

                        if (!skip) {
                            for (const auto& l : links) {
                                if (get<0>(l) == parent && get<1>(l) == name2) {
                                    skip = true;
                                    break;
                                }
                            }
                        }

                        if (!skip)
                            links.emplace_back(parent, name2);
                    }
                }

                break;
            }

            case ntfs_attribute::REPARSE_POINT: {
                if (att.FormCode == NTFS_ATTRIBUTE_FORM::RESIDENT_FORM) {
                    reparse_point.resize(res_data.size());
                    memcpy(reparse_point.data(), res_data.data(), res_data.size());
                } else {
                    list<mapping> rp_mappings;

                    read_nonresident_mappings(att, rp_mappings, cluster_size, att.Form.Nonresident.ValidDataLength);

                    reparse_point.resize((size_t)sector_align(att.Form.Nonresident.FileSize, cluster_size));
                    memset(reparse_point.data(), 0, reparse_point.size());

                    for (const auto& m : rp_mappings) {
                        if (m.lcn == 0) // sparse
                            continue;

                        if (m.vcn + m.length > reparse_point.size() / cluster_size)
                            throw formatted_error("Reparse point mappings went beyond end of buffer");

                        dev.read(m.lcn * cluster_size, reparse_point.data() + (m.vcn * cluster_size),
                                 (size_t)(m.length * cluster_size));
                    }

                    reparse_point.resize((size_t)att.Form.Nonresident.FileSize);
                }

                symlink.clear();

                if (is_dir)
                    break;

                const auto& rpb = *reinterpret_cast<const REPARSE_DATA_BUFFER*>(reparse_point.data());

                if (reparse_point.size() < offsetof(REPARSE_DATA_BUFFER, Reserved) ||
                    reparse_point.size() < rpb.ReparseDataLength + offsetof(REPARSE_DATA_BUFFER, GenericReparseBuffer.DataBuffer)) {
                    add_warning("Reparse point buffer was truncated.");
                    break;
                }

                auto len = rpb.ReparseDataLength + offsetof(REPARSE_DATA_BUFFER, GenericReparseBuffer.DataBuffer);

                switch (rpb.ReparseTag) {
                    case IO_REPARSE_TAG_SYMLINK:
                        if (len < offsetof(REPARSE_DATA_BUFFER, SymbolicLinkReparseBuffer.PathBuffer) ||
                            (len < offsetof(REPARSE_DATA_BUFFER, SymbolicLinkReparseBuffer.PathBuffer) +
                                            rpb.SymbolicLinkReparseBuffer.PrintNameOffset +
                                            rpb.SymbolicLinkReparseBuffer.PrintNameLength)) {
                            add_warning("Symlink reparse point buffer was truncated.");
                        } else if (rpb.SymbolicLinkReparseBuffer.Flags & SYMLINK_FLAG_RELATIVE) {
                            u16string_view sv(&rpb.SymbolicLinkReparseBuffer.PathBuffer[rpb.SymbolicLinkReparseBuffer.PrintNameOffset / sizeof(char16_t)],
                                              rpb.SymbolicLinkReparseBuffer.PrintNameLength / sizeof(char16_t));
                            symlink = utf16_to_utf8(sv);

                            for (auto& c : symlink) {
                                if (c == '\\')
                                    c = '/';
                            }

                            reparse_point.clear();
                        }
                    break;

                    case IO_REPARSE_TAG_LX_SYMLINK:
                        if (len < offsetof(REPARSE_DATA_BUFFER, LxSymlink.name))
                            add_warning("LXSS reparse point buffer was truncated.");
                        else {
                            symlink = string_view(rpb.LxSymlink.name, len - offsetof(REPARSE_DATA_BUFFER, LxSymlink.name));
                            reparse_point.clear();
                        }
                    break;
                }

                break;
            }

            case ntfs_attribute::SECURITY_DESCRIPTOR: {
                auto max_sd_size = (uint32_t)(tree_size - sizeof(btrfs_header) - sizeof(btrfs_item) - sizeof(btrfs_dir_item) - sizeof(EA_NTACL) + 1);

                if (att.FormCode == NTFS_ATTRIBUTE_FORM::RESIDENT_FORM) {
                    if (att.Form.Resident.ValueLength > max_sd_size) {
                        add_warning("Skipping overly large SD ({} > {})", att.Form.Resident.ValueLength, max_sd_size);
                        break;
                    }

                    sd.resize(res_data.size());
                    memcpy(sd.data(), res_data.data(), res_data.size());
                } else {
                    if (att.Form.Nonresident.FileSize > max_sd_size) {
                        add_warning("Skipping overly large SD ({} > {})", att.Form.Nonresident.FileSize, max_sd_size);
                        break;
                    }

                    list<mapping> sd_mappings;

                    read_nonresident_mappings(att, sd_mappings, cluster_size, att.Form.Nonresident.ValidDataLength);

                    sd.resize((size_t)sector_align(att.Form.Nonresident.FileSize, cluster_size));
                    memset(sd.data(), 0, sd.size());

                    for (const auto& m : sd_mappings) {
                        if (m.lcn == 0) // sparse
                            continue;

                        if (m.vcn + m.length > sd.size() / cluster_size)
                            throw formatted_error("SD mappings went beyond end of buffer");

                        dev.read(m.lcn * cluster_size, sd.data() + (m.vcn * cluster_size),
                                 (size_t)(m.length * cluster_size));
                    }

                    sd.resize((size_t)att.Form.Nonresident.FileSize);
                }

                break;
            }

            case ntfs_attribute::EA: {
                buffer_t eabuf;
                string_view sv;

                if (att.FormCode == NTFS_ATTRIBUTE_FORM::NONRESIDENT_FORM) {
                    list<mapping> ea_mappings;

                    read_nonresident_mappings(att, ea_mappings, cluster_size, att.Form.Nonresident.ValidDataLength);

                    eabuf.resize((size_t)sector_align(att.Form.Nonresident.FileSize, cluster_size));
                    memset(eabuf.data(), 0, eabuf.size());

                    for (const auto& m : ea_mappings) {
                        if (m.lcn == 0) // sparse
                            continue;

                        if (m.vcn + m.length > eabuf.size() / cluster_size)
                            throw formatted_error("EA mappings went beyond end of buffer");

                        dev.read(m.lcn * cluster_size, eabuf.data() + (m.vcn * cluster_size),
                                 (size_t)(m.length * cluster_size));
                    }

                    sv = string_view((char*)eabuf.data(), (size_t)att.Form.Nonresident.FileSize);
                } else
                    sv = res_data;

                do {
                    auto& ead = *(ea_data*)sv.data();

                    if (sv.length() < offsetof(ea_data, EaName)) {
                        add_warning("truncated EA ({} bytes, expected at least {})", sv.length(), offsetof(ea_data, EaName));
                        break;
                    }

                    if (ead.NextEntryOffset > sv.length()) {
                        add_warning("truncated EA ({} > {})", ead.NextEntryOffset, sv.length());
                        break;
                    }

                    if (offsetof(ea_data, EaName) + ead.EaNameLength + 1 + ead.EaValueLength > ead.NextEntryOffset) {
                        add_warning("EA overflow ({} + {} + 1 + {} > {})", offsetof(ea_data, EaName), ead.EaNameLength,
                                    ead.EaValueLength, ead.NextEntryOffset);
                        break;
                    }

                    auto ea_name = string_view(ead.EaName, ead.EaNameLength);
                    buffer_t ea_value(ead.EaValueLength);

                    memcpy(ea_value.data(), &ead.EaName[ead.EaNameLength + 1], ea_value.size());

                    eas.emplace(ea_name, move(ea_value));

                    if (ead.NextEntryOffset == 0)
                        break;

                    sv = sv.substr(ead.NextEntryOffset);
                } while (!sv.empty());

                break;
            }

            default:
            break;
        }

        return true;
    });

    if (skipping)
        return;

    // skip page files
    if (links.size() == 1 && get<0>(links.front()) == NTFS_ROOT_DIR_INODE) {
        if (string_eq_ci(get<1>(links.front()), "pagefile.sys") || string_eq_ci(get<1>(links.front()), "hiberfil.sys") ||
            string_eq_ci(get<1>(links.front()), "swapfile.sys"))
            return;
    }

    if (links.empty())
        return; // don't create orphaned inodes

    // FIXME - form user.EA xattr from EAs we don't recognize

    memset(&ii, 0, sizeof(btrfs_inode_item));

    optional<uint32_t> mode;
    auto item_type = btrfs_dir_item_type::unknown;
    bool has_lxattrb = false;

    auto set_mode = [&](uint32_t& m) {
        if (is_dir && !__S_ISTYPE(m, __S_IFDIR)) {
            add_warning("mode did not have S_IFDIR set, setting.");
            m &= ~__S_IFMT;
            m |= __S_IFDIR;
        } else if (!is_dir && __S_ISTYPE(m, __S_IFDIR)) {
            add_warning("mode had S_IFDIR set, clearing.");
            m &= ~__S_IFMT;
            m |= __S_IFREG;
        }

        switch (m & __S_IFMT) {
            case __S_IFREG:
                item_type = btrfs_dir_item_type::reg_file;
                break;

            case __S_IFDIR:
                item_type = btrfs_dir_item_type::dir;
                break;

            case __S_IFCHR:
                item_type = btrfs_dir_item_type::chrdev;
                break;

            case __S_IFBLK:
                item_type = btrfs_dir_item_type::blkdev;
                break;

            case __S_IFIFO:
                item_type = btrfs_dir_item_type::fifo;
                break;

            case __S_IFSOCK:
                item_type = btrfs_dir_item_type::sock;
                break;

            case __S_IFLNK:
                item_type = btrfs_dir_item_type::symlink;
                break;

            default:
                add_warning("Unrecognized inode type {:o}.", m & __S_IFMT);
        }
    };

    for (const auto& ea : eas) {
        const auto& n = ea.first;
        const auto& v = ea.second;

        if (n == "$LXUID") {
            if (v.size() != sizeof(uint32_t)) {
                add_warning("$LXUID EA was {} bytes, expected {}", v.size(), sizeof(uint32_t));
                continue;
            }

            ii.uid = *(uint32_t*)v.data();
        } else if (n == "$LXGID") {
            if (v.size() != sizeof(uint32_t)) {
                add_warning("$LXGID EA was {} bytes, expected {}", v.size(), sizeof(uint32_t));
                continue;
            }

            ii.gid = *(uint32_t*)v.data();
        } else if (n == "$LXMOD") {
            if (v.size() != sizeof(uint32_t)) {
                add_warning("$LXMOD EA was {} bytes, expected {}", v.size(), sizeof(uint32_t));
                continue;
            }

            mode = *(uint32_t*)v.data();

            set_mode(mode.value());
        } else if (n == "$LXDEV") {
            if (v.size() != sizeof(lxdev)) {
                add_warning("$LXDEV EA was {} bytes, expected {}", v.size(), sizeof(lxdev));
                continue;
            }

            const auto& d = *(lxdev*)v.data();

            if (d.minor >= 0x100000) {
                add_warning("minor value {} is too large for Btrfs", d.minor);
                continue;
            }

            ii.rdev = (d.major << 20) | (d.minor & 0xfffff);
        } else if (n == "LXATTRB") {
            if (v.size() != sizeof(lxattrb)) {
                add_warning("LXATTRB EA was {} bytes, expected {}", v.size(), sizeof(lxattrb));
                continue;
            }

            const auto& l = *(lxattrb*)v.data();

            if (l.format != 0) {
                add_warning("LXATTRB format was {}, expected 0", l.format);
                continue;
            }

            if (l.version != 1) {
                add_warning("LXATTRB version was {}, expected 1", l.version);
                continue;
            }

            mode = l.mode;
            set_mode(mode.value());

            ii.uid = l.uid;
            ii.gid = l.gid;
            ii.rdev = l.rdev;
            ii.atime.sec = l.atime;
            ii.atime.nsec = l.atime_ns;
            ii.mtime.sec = l.mtime;
            ii.mtime.nsec = l.mtime_ns;
            ii.ctime.sec = l.ctime;
            ii.ctime.nsec = l.ctime_ns;

            has_lxattrb = true;
        } else if (n == "LX.SECURITY.CAPABILITY") {
            static const string_view lxea = "lxea";

            if (v.size() < lxea.length()) {
                add_warning("LX.SECURITY.CAPABILITY EA was {} bytes, expected at least {}", v.size(), lxea.length());
                continue;
            }

            if (string_view((char*)v.data(), lxea.length()) != lxea) {
                add_warning("LX.SECURITY.CAPABILITY EA prefix was not \"{}\"", lxea);
                continue;
            }

            buffer_t v2(v.size() - lxea.length());
            memcpy(v2.data(), v.data() + lxea.length(), v2.size());

            xattrs.emplace(EA_CAP, make_pair(EA_CAP_HASH, v2));
        } else {
            static const string_view recognized_eas[] = {
                "$KERNEL.PURGE.APPXFICACHE",
                "$KERNEL.PURGE.ESBCACHE",
                "$CI.CATALOGHINT",
                "C8A05BC0-3FA8-49E9-8148-61EE14A67687.CSC.DATABASE",
                "C8A05BC0-3FA8-49E9-8148-61EE14A67687.CSC.DATABASEEX1",
                "C8A05BC0-3FA8-49E9-8148-61EE14A67687.CSC.EPOCHEA",
                "APPLICENSING",
                "C8A05BC0-3FA8-49E9-8148-61EE14A67687.CSC.COMMON",
                "C8A05BC0-3FA8-49E9-8148-61EE14A67687.CSC.COMMONEX",
                "C8A05BC0-3FA8-49E9-8148-61EE14A67687.CSC.COMMONEX_1"
                "C8A05BC0-3FA8-49E9-8148-61EE14A67687.CSC.USER",
                "$KERNEL.PURGE.SMARTLOCKER.VALID",
                "$KERNEL.SMARTLOCKER.ORIGINCLAIM",
                "$KERNEL.PURGE.APPID.HASHINFO",
                "$KERNEL.SMARTLOCKER.HASH",
                "$KERNEL.PURGE.CIPCACHE",
                "$KERNEL.SMARTLOCKER.UNINSTALLSTRINGS"
            };

            bool found = false;
            for (const auto& r : recognized_eas) {
                if (r == n) {
                    found = true;
                    break;
                }
            }

            if (!found)
                add_warning("Unrecognized EA {}", n);
        }
    }

    if (!wof_mappings.empty()) {
        auto len = wof_compressed_data.size();

        wof_compressed_data.resize(sector_align(len, cluster_size));
        memset(wof_compressed_data.data(), 0, wof_compressed_data.size());

        for (const auto& m : wof_mappings) {
            dev.read(m.lcn * cluster_size, wof_compressed_data.data() + (m.vcn * cluster_size),
                     (size_t)(m.length * cluster_size));
        }

        wof_compressed_data.resize(len);
    }

    if (compression_unit != 0) {
        uint64_t cus = 1ull << compression_unit;
        buffer_t compdata((size_t)(cus * cluster_size));

        try {
            while (!mappings.empty()) {
                uint64_t clusters = 0, compsize;
                bool compressed = false;

                while (clusters < cus) {
                    if (mappings.empty()) {
                        compressed = true;
                        memset(compdata.data() + (clusters * cluster_size), 0, (size_t)((cus - clusters) * cluster_size));
                        break;
                    }

                    auto& m = mappings.front();
                    auto l = min(m.length, cus - clusters);

                    if (m.lcn == 0) {
                        memset(compdata.data() + (clusters * cluster_size), 0, (size_t)(l * cluster_size));

                        if (l < m.length) {
                            m.vcn += l;
                            m.length -= l;
                        } else
                            mappings.pop_front();

                        compressed = true;
                    } else {
                        dev.read(m.lcn * cluster_size, compdata.data() + (clusters * cluster_size),
                                 (size_t)(l * cluster_size));

                        if (l < m.length) {
                            m.lcn += l;
                            m.vcn += l;
                            m.length -= l;
                        } else
                            mappings.pop_front();
                    }

                    clusters += l;
                }

                if (!compressed) {
                    if (filename.empty())
                        filename = f.get_filename();

                    inline_data.insert(inline_data.end(), compdata.begin(), compdata.end());
                } else {
                    compsize = compdata.size();

                    if (file_size - inline_data.size() < compsize)
                        compsize = file_size - inline_data.size();

                    auto decomp = lznt1_decompress(string_view((char*)compdata.data(), compdata.size()), (uint32_t)compsize);
                    inline_data.insert(inline_data.end(), decomp.begin(), decomp.end());
                }

                if (inline_data.size() >= file_size) {
                    inline_data.resize((size_t)file_size);
                    mappings.clear();
                    break;
                }
            }
        } catch (const exception& e) {
            if (filename.empty())
                filename = f.get_filename();

            throw formatted_error("{}: {}", filename, e.what());
        }
    }

    for (const auto& w : warnings) {
        print(stderr, "{}\n", w);
    }

#undef add_warning

    const auto& si = *(const STANDARD_INFORMATION*)standard_info.data();

    if (standard_info.size() >= offsetof(STANDARD_INFORMATION, MaximumVersions)) {
        uint32_t defda = 0;

        atts = si.FileAttributes;

        if (links.size() == 1 && get<1>(links[0])[0] == '.')
            defda |= FILE_ATTRIBUTE_HIDDEN;

        if (is_dir) {
            defda |= FILE_ATTRIBUTE_DIRECTORY;
            atts |= FILE_ATTRIBUTE_DIRECTORY;
        } else {
            defda |= FILE_ATTRIBUTE_ARCHIVE;
            atts &= ~FILE_ATTRIBUTE_DIRECTORY;
        }

        if (!reparse_point.empty() || !symlink.empty())
            atts |= FILE_ATTRIBUTE_REPARSE_POINT;
        else
            atts &= ~FILE_ATTRIBUTE_REPARSE_POINT;

        if (atts != defda)
            atts_set = true;
    }

    if (standard_info.size() >= offsetof(STANDARD_INFORMATION, OwnerId)) {
        ii.otime = win_time_to_unix(si.CreationTime);

        if (!has_lxattrb) {
            ii.atime = win_time_to_unix(si.LastAccessTime);
            ii.mtime = win_time_to_unix(si.LastWriteTime);
            ii.ctime = win_time_to_unix(si.ChangeTime);
        }
    }

    if (sd.empty() && standard_info.size() >= offsetof(STANDARD_INFORMATION, QuotaCharged)) {
        auto sv = dev.find_sd(si.SecurityId, secure);

        if (sv.empty()) {
            clear_line();

            if (filename.empty())
                filename = f.get_filename();

            print(stderr, "Could not find SecurityId {} ({})\n", si.SecurityId, filename);
        } else {
            sd.resize(sv.size());
            memcpy(sd.data(), sv.data(), sv.size());
        }
    }

    if (reparse_point.size() > sizeof(uint32_t) && *(uint32_t*)reparse_point.data() == IO_REPARSE_TAG_WOF) {
        try {
            if (reparse_point.size() < offsetof(reparse_point_header, DataBuffer)) {
                throw formatted_error("IO_REPARSE_TAG_WOF reparse point buffer was {} bytes, expected at least {}.",
                                      reparse_point.size(), offsetof(reparse_point_header, DataBuffer));
            }

            auto rph = (reparse_point_header*)reparse_point.data();

            if (reparse_point.size() < offsetof(reparse_point_header, DataBuffer) + rph->ReparseDataLength) {
                throw formatted_error("IO_REPARSE_TAG_WOF reparse point buffer was {} bytes, expected {}.",
                                      reparse_point.size(), offsetof(reparse_point_header, DataBuffer) + rph->ReparseDataLength);
            }

            if (rph->ReparseDataLength < sizeof(wof_external_info)) {
                throw formatted_error("rph->ReparseDataLength was {} bytes, expected at least {}.",
                                      rph->ReparseDataLength, sizeof(wof_external_info));
            }

            auto wofei = (wof_external_info*)rph->DataBuffer;

            if (wofei->Version != WOF_CURRENT_VERSION)
                throw formatted_error("Unsupported WOF version {}.", wofei->Version);

            if (wofei->Provider == WOF_PROVIDER_WIM)
                throw formatted_error("Unsupported WOF provider WOF_PROVIDER_WIM.");
            else if (wofei->Provider != WOF_PROVIDER_FILE)
                throw formatted_error("Unsupported WOF provider {}.", wofei->Provider);

            if (rph->ReparseDataLength < sizeof(wof_external_info) + sizeof(file_provider_external_info_v0)) {
                throw formatted_error("rph->ReparseDataLength was {} bytes, expected {}.",
                                      rph->ReparseDataLength, sizeof(wof_external_info) + sizeof(file_provider_external_info_v0));
            }

            const auto& fpei = *(file_provider_external_info_v0*)&wofei[1];

            if (fpei.Version != FILE_PROVIDER_CURRENT_VERSION) {
                throw formatted_error("rph->FILE_PROVIDER_EXTERNAL_INFO_V0 Version was {}, expected {}.",
                                      fpei.Version, FILE_PROVIDER_CURRENT_VERSION);
            }

            auto wcdsv = string_view((char*)wof_compressed_data.data(), wof_compressed_data.size());
            buffer_t decomp;

            // Decompress into a temporary buffer, and only commit to it once we
            // know it succeeded. Otherwise, if decompression throws, we'd be left
            // with an empty inline_data but a non-zero file_size, which leads to
            // reading past the end of inline_data later on.

            switch (fpei.Algorithm) {
                case FILE_PROVIDER_COMPRESSION_XPRESS4K:
                    decomp = do_xpress_decompress(wcdsv, (uint32_t)file_size, 4096);
                    break;

                case FILE_PROVIDER_COMPRESSION_LZX:
                    decomp = do_lzx_decompress(wcdsv, (uint32_t)file_size);
                    break;

                case FILE_PROVIDER_COMPRESSION_XPRESS8K:
                    decomp = do_xpress_decompress(wcdsv, (uint32_t)file_size, 8192);
                    break;

                case FILE_PROVIDER_COMPRESSION_XPRESS16K:
                    decomp = do_xpress_decompress(wcdsv, (uint32_t)file_size, 16384);
                    break;

                default:
                    throw formatted_error("Unrecognized WOF compression algorithm {}", fpei.Algorithm);
            }

            reparse_point.clear();
            mappings.clear();
            inline_data.swap(decomp);
        } catch (const exception& e) {
            if (filename.empty())
                filename = f.get_filename();

            print(stderr, "{}: {}\n", filename, e.what());
        }
    }

    ii.generation = 1;
    ii.transid = 1;

    if (!is_dir && !reparse_point.empty()) {
        inline_data = reparse_point;
        file_size = reparse_point.size();
        vdl = inline_data.size();
    } else if (!symlink.empty()) {
        mappings.clear();
        file_size = symlink.size();

        inline_data.resize(symlink.size());
        memcpy(inline_data.data(), symlink.data(), symlink.size());

        vdl = inline_data.size();
    }

    if (!is_dir)
        ii.size = file_size;

    ii.nlink = (uint32_t)links.size();

    if (mode.has_value())
        ii.mode = mode.value();
    else {
        if (is_dir)
            ii.mode = __S_IFDIR | S_IRUSR | S_IWUSR | S_IXUSR | S_IRGRP | S_IXGRP | S_IROTH | S_IXOTH;
        else
            ii.mode = __S_IFREG | S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH;

        if (!symlink.empty())
            ii.mode |= __S_IFLNK;
    }

    ii.sequence = 1;

    if (nocsum && !is_dir)
        ii.flags = BTRFS_INODE_NODATACOW | BTRFS_INODE_NODATASUM;

    if (!mappings.empty()) {
        buffer_t buf(sizeof(btrfs_file_extent_item));
        auto& ed = *(btrfs_file_extent_item*)buf.data();

        mapped_inodes++;

        ed.generation = 1;
        ed.compression = btrfs_compression_type::none;
        ed.encryption = 0;
        ed.other_encoding = 0;
        ed.type = btrfs_file_extent_item_type::reg;

        process_mappings(dev, inode, mappings, runs);

        if (vdl < file_size) {
            uint64_t alloc_size = sector_align(file_size, cluster_size);
            uint64_t alloc_vdl = sector_align(vdl, cluster_size);

            if (!mappings.empty() && (mappings.back().vcn + mappings.back().length) < alloc_size / cluster_size) {
                mappings.emplace_back(0, mappings.back().vcn + mappings.back().length,
                                        (alloc_size / cluster_size) - mappings.back().vcn - mappings.back().length);
            }

            while (alloc_vdl < alloc_size) { // for whole clusters, replace with sparse extents
                if (!mappings.empty()) {
                    auto& m = mappings.back();

                    if (m.length * cluster_size > alloc_size - alloc_vdl) {
                        uint64_t sub = (alloc_size - alloc_vdl) / cluster_size;

                        if (sub > 0) {
                            m.length -= sub;
                            alloc_size -= sub * cluster_size;
                        }

                        break;
                    } else {
                        alloc_size -= m.length * cluster_size;
                        mappings.pop_back();
                    }
                } else {
                    alloc_size = alloc_vdl;
                    break;
                }
            }

            if (vdl < alloc_size) { // zero end of final sector if necessary
                uint64_t last_cluster_start = (mappings.back().lcn + mappings.back().length - 1) * cluster_size;
                uint64_t sector_in_cluster = (vdl % cluster_size) / sector_size * sector_size;

                buffer_t sector(sector_size);

                dev.read(last_cluster_start + sector_in_cluster, sector.data(), sector.size());

                memset(sector.data() + (vdl % sector_size), 0, sector_size - (vdl % sector_size));

                dev.write(last_cluster_start + sector_in_cluster, sector.data(), sector.size());
            }
        }

        for (const auto& m : mappings) {
            if (m.lcn != 0) { // not sparse
                ed.ram_bytes = ed.disk_num_bytes = ed.num_bytes = m.length * dev.boot_sector->BytesPerSector * dev.boot_sector->SectorsPerCluster;
                ii.nbytes += ed.ram_bytes;

                ed.disk_bytenr = (m.lcn * dev.boot_sector->BytesPerSector * dev.boot_sector->SectorsPerCluster) + chunk_virt_offset;
                ed.offset = 0;

                add_item(r, inode, btrfs_key_type::EXTENT_DATA, m.vcn * dev.boot_sector->BytesPerSector * dev.boot_sector->SectorsPerCluster, buf);
            }
        }
    } else if (!inline_data.empty()) {
        if (inline_data.size() > max_inline) {
            buffer_t buf(sizeof(btrfs_file_extent_item));
            auto compression = opt_compression;

            auto& ed = *(btrfs_file_extent_item*)buf.data();

            rewritten_inodes++;

            ed.generation = 1;
            ed.compression = btrfs_compression_type::none;
            ed.encryption = 0;
            ed.other_encoding = 0;
            ed.type = btrfs_file_extent_item_type::reg;

            // round to nearest sector, and zero end

            if (inline_data.size() & (sector_size - 1)) {
                auto oldlen = inline_data.size();

                inline_data.resize((size_t)sector_align(inline_data.size(), sector_size));
                memset(inline_data.data() + oldlen, 0, inline_data.size() - oldlen);
            }

            // FIXME - do by sparse extents, if longer than a sector
            if (vdl < inline_data.size())
                memset(inline_data.data() + vdl, 0, (size_t)(inline_data.size() - vdl));

            uint64_t pos = 0;
            string_view data{(char*)inline_data.data(), inline_data.size()};

            while (!data.empty()) {
                uint64_t len, lcn, cl;
                bool inserted = false;
                buffer_t compdata;

                if (compression == btrfs_compression_type::none)
                    len = min((size_t)max_extent_size, data.length());
#if defined(WITH_ZLIB) || defined(WITH_LZO) || defined(WITH_ZSTD)
                else if (data.length() <= cluster_size) {
                    len = min((size_t)max_extent_size, data.length());
                    ed.compression = btrfs_compression_type::none;
                } else {
                    optional<buffer_t> c;

                    len = min((size_t)max_comp_extent_size, data.length());

                    switch (compression) {
#ifdef WITH_ZLIB
                        case btrfs_compression_type::zlib:
                            c = zlib_compress(data.substr(0, len), cluster_size);
                            break;
#endif

#ifdef WITH_LZO
                        case btrfs_compression_type::lzo:
                            c = lzo_compress(data.substr(0, len), cluster_size);
                            break;
#endif

#ifdef WITH_ZSTD
                        case btrfs_compression_type::zstd:
                            c = zstd_compress(data.substr(0, len), cluster_size);
                            break;
#endif
                        default:
                            break;
                    }

                    if (c.has_value()) {
                        compdata = c.value();
                        ed.compression = compression;

                        ii.flags |= BTRFS_INODE_COMPRESS;
                    } else // incompressible
                        ed.compression = btrfs_compression_type::none;

                    // if first part of file incompressible, give up on rest and add nocomp flag
                    if (pos == 0 && ed.compression == btrfs_compression_type::none) {
                        ii.flags |= BTRFS_INODE_NOCOMPRESS;
                        compression = btrfs_compression_type::none;
                        len = min((size_t)max_extent_size, data.length());
                    }

                    // FIXME - set xattr for compression type?
                }
#endif

                ed.ram_bytes = ed.num_bytes = len;
                ed.disk_num_bytes = ed.compression == btrfs_compression_type::none ? len : compdata.size();
                ii.nbytes += ed.ram_bytes;

                ed.disk_bytenr = allocate_data(ed.disk_num_bytes, true);
                ed.offset = 0;

                if (ed.compression == btrfs_compression_type::none)
                    dev.write(ed.disk_bytenr - chunk_virt_offset, (uint8_t*)data.data(), (size_t)len);
                else
                    dev.write(ed.disk_bytenr - chunk_virt_offset, compdata.data(), compdata.size());

                add_item(r, inode, btrfs_key_type::EXTENT_DATA, pos, buf);

                lcn = (ed.disk_bytenr - chunk_virt_offset) / cluster_size;
                cl = ed.disk_num_bytes / cluster_size;

                auto& rl = runs[(ed.disk_bytenr - chunk_virt_offset) / data_chunk_size];

                for (auto it = rl.begin(); it != rl.end(); it++) {
                    auto& r = *it;

                    if (r.offset >= lcn + cl) {
                        rl.emplace(it, lcn, cl, inode, pos / cluster_size, false, true);
                        inserted = true;
                        break;
                    }
                }

                if (!inserted)
                    rl.emplace_back(lcn, cl, inode, pos / cluster_size, false, true);

                if (data.length() > len) {
                    pos += len;
                    data = data.substr((size_t)len);
                } else
                    break;
            }

            inline_data.clear();
        } else {
            buffer_t buf(offsetof(btrfs_file_extent_item, disk_bytenr) + inline_data.size());

            auto& ed = *(btrfs_file_extent_item*)buf.data();

            inline_inodes++;

            // FIXME - compress inline extents?

            ed.generation = 1;
            ed.ram_bytes = inline_data.size();
            ed.compression = btrfs_compression_type::none;
            ed.encryption = 0;
            ed.other_encoding = 0;
            ed.type = btrfs_file_extent_item_type::inline_extent;

            memcpy(&ed.disk_bytenr, inline_data.data(), inline_data.size());

            if (vdl < inline_data.size())
                memset((uint8_t*)&ed.disk_bytenr + vdl, 0, (size_t)(inline_data.size() - vdl));

            add_item_move(r, inode, btrfs_key_type::EXTENT_DATA, 0, buf);

            ii.nbytes = inline_data.size();
        }
    }

    add_item(r, inode, btrfs_key_type::INODE_ITEM, 0, &ii, sizeof(btrfs_inode_item));

    if (item_type == btrfs_dir_item_type::unknown) {
        if (is_dir)
            item_type = btrfs_dir_item_type::dir;
        else if (!symlink.empty())
            item_type = btrfs_dir_item_type::symlink;
        else
            item_type = btrfs_dir_item_type::reg_file;
    }

    for (const auto& l : links) {
        if (get<0>(l) == NTFS_ROOT_DIR_INODE)
            link_inode(r, inode, BTRFS_FIRST_FREE_OBJECTID, get<1>(l), item_type);
        else
            link_inode(r, inode, get<0>(l) + inode_offset, get<1>(l), item_type);
    }

    if (!sd.empty()) {
        // FIXME - omit SD if only one hard link and implied from parent?
        xattrs.emplace(EA_NTACL, make_pair(EA_NTACL_HASH, sd));
    }

    if (atts_set) {
        char val[16], *val2;

        val2 = &val[sizeof(val) - 1];

        do {
            uint8_t c = atts % 16;
            *val2 = (char)(c <= 9 ? (c + '0') : (c - 0xa + 'a'));

            val2--;
            atts >>= 4;
        } while (atts != 0);

        *val2 = 'x';
        val2--;
        *val2 = '0';

        auto sv = string_view(val2, val + sizeof(val) - val2);
        buffer_t buf(sv.size());

        memcpy(buf.data(), sv.data(), sv.size());

        xattrs.emplace(EA_DOSATTRIB, make_pair(EA_DOSATTRIB_HASH, buf));
    }

    if (!reparse_point.empty() && is_dir)
        xattrs.emplace(EA_REPARSE, make_pair(EA_REPARSE_HASH, reparse_point));

    for (const auto& xa : xattrs) {
        // FIXME - collisions (make hash key of map?)
        set_xattr(r, inode, xa.first, get<0>(xa.second), get<1>(xa.second));
    }
}

static void create_inodes(root& r, const buffer_t& mftbmp, ntfs& dev, runs_t& runs, ntfs_file& secure,
                          btrfs_compression_type compression, bool nocsum) {
    list<space> inodes;
    list<uint64_t> skiplist;
    uint64_t total = 0, num = 0;

    r.dir_seqs[BTRFS_FIRST_FREE_OBJECTID] = 3;

    parse_bitmap(mftbmp, inodes);

    for (const auto& l : inodes) {
        total += l.length;
    }

    while (!inodes.empty()) {
        auto& run = inodes.front();
        uint64_t ntfs_inode = run.offset;
        uint64_t inode = ntfs_inode + inode_offset;
        bool dir;

        try {
            if (ntfs_inode >= first_ntfs_inode)
                add_inode(r, inode, ntfs_inode, dir, runs, secure, dev, skiplist, compression, nocsum);
            else if (ntfs_inode != NTFS_ROOT_DIR_INODE)
                populate_skip_list(dev, ntfs_inode, skiplist);
        } catch (...) {
            clear_line();
            throw;
        }

        num++;
        print("Processing inode {} / {} ({:1.1f}%)\r", num, total, (float)num * 100.0f / (float)total);
        fflush(stdout);

        if (run.length == 1)
            inodes.pop_front();
        else {
            run.offset++;
            run.length--;
        }
    }

    print("\n");
}

static uint64_t get_extent_data_ref_hash2(uint64_t root, uint64_t objid, uint64_t offset) {
    uint32_t high_crc = 0xffffffff, low_crc = 0xffffffff;

    high_crc = calc_crc32c(high_crc, (uint8_t*)&root, sizeof(uint64_t));
    low_crc = calc_crc32c(low_crc, (uint8_t*)&objid, sizeof(uint64_t));
    low_crc = calc_crc32c(low_crc, (uint8_t*)&offset, sizeof(uint64_t));

    return ((uint64_t)high_crc << 31) ^ (uint64_t)low_crc;
}

static void create_data_extent_items(root& extent_root, const runs_t& runs, uint32_t cluster_size, uint64_t image_subvol_id,
                                     uint64_t image_inode) {
    for (const auto& rs : runs) {
        for (const auto& r : rs.second) {
            uint64_t img_addr;

            if (r.inode == dummy_inode)
                continue;

            if (r.relocated) {
                for (const auto& reloc : relocs) {
                    if (reloc.new_start == r.offset) {
                        img_addr = reloc.old_start * cluster_size;
                        break;
                    }
                }
            } else
                img_addr = r.offset * cluster_size;

            if (r.inode == 0) {
                data_item di;

                di.extent_item.refs = 1;
                di.extent_item.generation = 1;
                di.extent_item.flags = BTRFS_EXTENT_FLAG_DATA;
                di.type = btrfs_key_type::EXTENT_DATA_REF;
                di.edr.root = image_subvol_id;
                di.edr.objectid = image_inode;
                di.edr.count = 1;
                di.edr.offset = img_addr;

                add_item(extent_root, (r.offset * cluster_size) + chunk_virt_offset, btrfs_key_type::EXTENT_ITEM, r.length * cluster_size,
                         &di, sizeof(data_item));
            } else if (r.not_in_img) {
                data_item di;

                di.extent_item.refs = 1;
                di.extent_item.generation = 1;
                di.extent_item.flags = BTRFS_EXTENT_FLAG_DATA;
                di.type = btrfs_key_type::EXTENT_DATA_REF;
                di.edr.root = BTRFS_FS_TREE_OBJECTID;
                di.edr.objectid = r.inode;
                di.edr.count = 1;
                di.edr.offset = r.file_offset * cluster_size;

                add_item(extent_root, (r.offset * cluster_size) + chunk_virt_offset, btrfs_key_type::EXTENT_ITEM, r.length * cluster_size,
                         &di, sizeof(data_item));
            } else {
                data_item2 di2;
                btrfs_extent_data_ref* e1;
                btrfs_extent_data_ref* e2;

                di2.extent_item.refs = 2;
                di2.extent_item.generation = 1;
                di2.extent_item.flags = BTRFS_EXTENT_FLAG_DATA;
                di2.type1 = btrfs_key_type::EXTENT_DATA_REF;
                di2.type2 = btrfs_key_type::EXTENT_DATA_REF;

                auto hash1 = get_extent_data_ref_hash2(image_subvol_id, image_inode, img_addr);
                auto hash2 = get_extent_data_ref_hash2(BTRFS_FS_TREE_OBJECTID, r.inode, r.file_offset * cluster_size);

                if (hash2 > hash1) {
                    e1 = &di2.edr2;
                    e2 = &di2.edr1;
                } else {
                    e1 = &di2.edr1;
                    e2 = &di2.edr2;
                }

                e1->root = image_subvol_id;
                e1->objectid = image_inode;
                e1->count = 1;
                e1->offset = img_addr;
                e2->root = BTRFS_FS_TREE_OBJECTID;
                e2->objectid = r.inode;
                e2->count = 1;
                e2->offset = r.file_offset * cluster_size;

                add_item(extent_root, (r.offset * cluster_size) + chunk_virt_offset, btrfs_key_type::EXTENT_ITEM, r.length * cluster_size,
                         &di2, sizeof(data_item2));
            }
        }
    }
}

#ifdef USE_MMAP
// Reading a memory-mapped block device raises SIGBUS rather than returning EIO
// if the underlying sector can't be read (e.g. a failing disk). Catch that, so
// we can tell the user what happened rather than just dying.

static volatile uint8_t* mmap_cur_ptr = nullptr;
static volatile size_t mmap_cur_length = 0;
static volatile uint64_t mmap_cur_off = 0;

static void sigbus_write_hex(char* buf, size_t& pos, uint64_t v) {
    char tmp[16];
    size_t n = 0;

    do {
        tmp[n++] = "0123456789abcdef"[v & 0xf];
        v >>= 4;
    } while (v != 0);

    while (n > 0) {
        buf[pos++] = tmp[--n];
    }
}

static void sigbus_handler(int, siginfo_t* si, void*) {
    static const char msg1[] = "\nI/O error reading device near offset ";
    static const char msg2[] = "\nI/O error reading device.";
    static const char msg3[] = " The disk may have bad sectors; check dmesg. The NTFS filesystem has not been converted.\n";
    char buf[256];
    size_t pos = 0;
    auto addr = (uint8_t*)si->si_addr;
    auto base = (uint8_t*)mmap_cur_ptr;

    if (base && addr >= base && addr < base + mmap_cur_length) {
        memcpy(buf, msg1, sizeof(msg1) - 1);
        pos = sizeof(msg1) - 1;
        buf[pos++] = '0';
        buf[pos++] = 'x';
        sigbus_write_hex(buf, pos, mmap_cur_off + (uint64_t)(addr - base));
        buf[pos++] = '.';
    } else {
        memcpy(buf, msg2, sizeof(msg2) - 1);
        pos = sizeof(msg2) - 1;
    }

    memcpy(buf + pos, msg3, sizeof(msg3) - 1);
    pos += sizeof(msg3) - 1;

    [[maybe_unused]] auto ret = ::write(STDERR_FILENO, buf, pos);

    _exit(1);
}

class memory_map {
public:
    memory_map(int fd, uint64_t off, size_t length) : length(length) {
        ptr = (uint8_t*)mmap(nullptr, length, PROT_READ, MAP_SHARED, fd, off);

        if (ptr == MAP_FAILED)
            throw formatted_error("mmap failed (errno = {})", errno);

        mmap_cur_ptr = ptr;
        mmap_cur_length = length;
        mmap_cur_off = off;
    }

    ~memory_map() {
        mmap_cur_ptr = nullptr;
        mmap_cur_length = 0;

        munmap(ptr, length);
    }

    uint8_t* ptr;
    size_t length;
};
#endif

static void calc_checksums(root& csum_root, runs_t runs, ntfs& dev, enum btrfs_csum_type csum_type) {
    uint32_t sector_size = 0x1000; // FIXME
    uint32_t cluster_size = dev.boot_sector->BytesPerSector * dev.boot_sector->SectorsPerCluster;
    list<space> runs2;
    uint64_t total = 0, num = 0;
    uint32_t csum_size;

    switch (csum_type) {
        case btrfs_csum_type::crc32c:
            csum_size = sizeof(uint32_t);
            break;

        case btrfs_csum_type::xxhash:
            csum_size = sizeof(uint64_t);
            break;

        case btrfs_csum_type::sha256:
        case btrfs_csum_type::blake2:
            csum_size = 32;
            break;
    }

    // See __MAX_CSUM_ITEMS in kernel

    auto max_run = (uint32_t)((tree_size - sizeof(btrfs_header) - (sizeof(btrfs_item) * 2)) / csum_size) - 1;

    // max_run is in sectors; convert to clusters for the run lists
    uint32_t max_run_clusters = max_run / (cluster_size / sector_size);

    // split and merge runs

    for (auto& r2 : runs) {
        auto& rs = r2.second;
        bool first = true;

        while (!rs.empty()) {
            auto& r = rs.front();

            if (r.inode == dummy_inode) {
                rs.pop_front();
                continue;
            }

            if (first || runs2.back().offset + runs2.back().length < r.offset || runs2.back().length == max_run_clusters) {
                // create new run

                if (r.length > max_run_clusters) {
                    runs2.emplace_back(r.offset, max_run_clusters);
                    r.offset += max_run_clusters;
                    r.length -= max_run_clusters;
                } else {
                    runs2.emplace_back(r.offset, r.length);
                    rs.pop_front();
                }

                first = false;

                continue;
            }

            // continue existing run

            if (runs2.back().length + r.length <= max_run_clusters) {
                runs2.back().length += r.length;
                rs.pop_front();
                continue;
            }

            r.offset += max_run_clusters - runs2.back().length;
            r.length -= max_run_clusters - runs2.back().length;
            runs2.back().length = max_run_clusters;
        }
    }

    for (const auto& r : runs2) {
        total += r.length * (cluster_size / sector_size);
    }

#ifdef USE_MMAP
    unique_ptr<memory_map> mm;
    uint64_t old_chunk = 0;

    struct sigaction sa, old_sa;

    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = sigbus_handler;
    sa.sa_flags = SA_SIGINFO;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGBUS, &sa, &old_sa);
#endif

    for (const auto& r : runs2) {
        buffer_t csums;

        if (r.offset * cluster_size >= orig_device_size)
            break;

        csums.resize((size_t)(r.length * cluster_size * csum_size / sector_size));

#ifdef USE_MMAP
        uint64_t chunk = (r.offset * cluster_size) / data_chunk_size;

        if (!mm || old_chunk != chunk) {
            mm.reset(new memory_map(dev.fd, chunk * data_chunk_size, min(data_chunk_size, orig_device_size - (chunk * data_chunk_size))));
            old_chunk = chunk;
        }

        string_view sv((char*)mm->ptr + ((r.offset * cluster_size) % data_chunk_size), r.length * cluster_size);
#else
        buffer_t data((size_t)(r.length * cluster_size));

        dev.read(r.offset * cluster_size, data.data(), data.size());

        auto sv = string_view((char*)data.data(), data.size());
#endif

        auto msg = [&]() {
            num++;

            if (num % 1000 == 0 || num == total) {
                print("Calculating checksums {} / {} ({:1.1f}%)\r", num, total, (float)num * 100.0f / (float)total);
                fflush(stdout);
            }
        };

        switch (csum_type) {
            case btrfs_csum_type::crc32c: {
                auto csum = (uint32_t*)&csums[0];

                while (sv.length() > 0) {
                    *csum = ~calc_crc32c(0xffffffff, (const uint8_t*)sv.data(), sector_size);

                    csum++;
                    sv = sv.substr(sector_size);

                    msg();
                }

                break;
            }

            case btrfs_csum_type::xxhash: {
                auto csum = (uint64_t*)&csums[0];

                while (sv.length() > 0) {
                    *csum = XXH64(sv.data(), sector_size, 0);

                    csum++;
                    sv = sv.substr(sector_size);

                    msg();
                }

                break;
            }

            case btrfs_csum_type::sha256: {
                auto csum = (uint8_t*)&csums[0];

                while (sv.length() > 0) {
                    calc_sha256(csum, sv.data(), sector_size);

                    csum += csum_size;
                    sv = sv.substr(sector_size);

                    msg();
                }

                break;
            }

            case btrfs_csum_type::blake2: {
                auto csum = (uint8_t*)&csums[0];

                while (sv.length() > 0) {
                    blake2b(csum, csum_size, sv.data(), sector_size);

                    csum += csum_size;
                    sv = sv.substr(sector_size);

                    msg();
                }

                break;
            }
        }

        add_item(csum_root, BTRFS_EXTENT_CSUM_OBJECTID, btrfs_key_type::EXTENT_CSUM, (r.offset * cluster_size) + chunk_virt_offset, &csums[0], (uint16_t)(r.length * cluster_size * csum_size / sector_size));
    }

#ifdef USE_MMAP
    mm.reset();
    sigaction(SIGBUS, &old_sa, nullptr);
#endif

    print("\n");
}

static void protect_cluster(ntfs& dev, runs_t& runs, uint64_t cluster) {
    if (!split_runs(dev, runs, cluster, 1, dummy_inode, 0))
        return;

    buffer_t data;
    uint32_t cluster_size = dev.boot_sector->BytesPerSector * dev.boot_sector->SectorsPerCluster;
    uint64_t addr = allocate_data(cluster_size, false) - chunk_virt_offset;

    if ((cluster + 1) * cluster_size > orig_device_size)
        data.resize((size_t)(orig_device_size - (cluster * cluster_size)));
    else
        data.resize((size_t)cluster_size);

    dev.read(cluster * cluster_size, data.data(), data.size());
    dev.write(addr, data.data(), data.size());

    relocs.emplace_back(cluster, 1, addr / cluster_size);

    uint64_t clusters_per_chunk = data_chunk_size / (uint64_t)cluster_size;
    uint64_t cluster_addr = (cluster * cluster_size) + chunk_virt_offset;

    for (auto& c : chunks) {
        if (c.offset <= cluster_addr && c.offset + c.length > cluster_addr) {
            c.used -= cluster_size;
            break;
        }
    }

    uint64_t chunk = (addr / (uint64_t)cluster_size) / clusters_per_chunk;

    if (runs.count(chunk) != 0) {
        auto& r = runs.at(chunk);

        for (auto it = r.begin(); it != r.end(); it++) {
            if (it->offset > addr / cluster_size) {
                r.emplace(it, addr / cluster_size, 1, 0, 0, true);
                return;
            }
        }
    }

    auto& r = runs[chunk];

    r.emplace_back(addr / cluster_size, 1, 0, 0, true);
}

static void protect_superblocks(ntfs& dev, runs_t& runs) {
    uint32_t cluster_size = dev.boot_sector->BytesPerSector * dev.boot_sector->SectorsPerCluster;

    unsigned int i = 1; // first superblock is in first megabyte
    while (btrfs_superblock_addrs[i] != 0) {
        if (btrfs_superblock_addrs[i] > device_size - sizeof(btrfs_super_block))
            break;

        uint64_t cluster_start = (btrfs_superblock_addrs[i] - (btrfs_superblock_addrs[i] % stripe_length)) / cluster_size;
        uint64_t cluster_end = sector_align(btrfs_superblock_addrs[i] - (btrfs_superblock_addrs[i] % stripe_length) + stripe_length, cluster_size) / cluster_size;

        for (uint64_t j = cluster_start; j < cluster_end; j++) {
            protect_cluster(dev, runs, j);
        }

        i++;
    }

    // also relocate first 1MB

    // FIXME - should try to merge these together
    for (size_t i = 0; i < reserved_area / cluster_size; i++) {
        protect_cluster(dev, runs, i);
    }

    if (reloc_last_sector)
        protect_cluster(dev, runs, device_size / cluster_size);

    if (last_chunk_end < device_size) {
        uint64_t cluster_start = last_chunk_end / cluster_size;
        uint64_t cluster_end = device_size / cluster_size;

        if (reloc_last_sector)
            cluster_end--;

        for (auto i = cluster_start; i <= cluster_end; i++) {
            protect_cluster(dev, runs, i);
        }
    }
}

static void clear_first_cluster(ntfs& dev) {
    uint32_t cluster_size = dev.boot_sector->BytesPerSector * dev.boot_sector->SectorsPerCluster;
    buffer_t data(cluster_size);

    memset(data.data(), 0, data.size());

    dev.write(0, data.data(), data.size());
}

static void calc_used_space(const runs_t& runs, uint32_t cluster_size) {
    for (const auto& rl : runs) {
        uint64_t offset = (rl.first * data_chunk_size) + chunk_virt_offset;

        if (rl.first == 0)
            offset += reserved_area;

        for (auto& c : chunks) {
            if (offset == c.offset) {
                for (const auto& r : rl.second) {
                    if ((r.offset * cluster_size) + chunk_virt_offset - c.offset < c.length)
                        c.used += r.length * cluster_size;
                }

                break;
            }
        }
    }
}

static void populate_root_root(root& root_root) {
    btrfs_inode_item ii;

    static const char default_subvol[] = "default";
    static const uint32_t default_hash = 0x8dbfc2d2;

    for (const auto& r : roots) {
        if (r.id != BTRFS_ROOT_TREE_OBJECTID && r.id != BTRFS_CHUNK_TREE_OBJECTID)
            add_to_root_root(r, root_root);
    }

    add_inode_ref(root_root, BTRFS_FS_TREE_OBJECTID, BTRFS_ROOT_TREE_DIR_OBJECTID, 0, "default");

    memset(&ii, 0, sizeof(btrfs_inode_item));

    ii.generation = 1;
    ii.transid = 1;
    ii.nlink = 1;
    ii.mode = __S_IFDIR | S_IRUSR | S_IWUSR | S_IXUSR | S_IRGRP | S_IXGRP | S_IROTH | S_IXOTH;

    add_item(root_root, BTRFS_ROOT_TREE_DIR_OBJECTID, btrfs_key_type::INODE_ITEM, 0, &ii, sizeof(btrfs_inode_item));

    add_inode_ref(root_root, BTRFS_ROOT_TREE_DIR_OBJECTID, BTRFS_ROOT_TREE_DIR_OBJECTID, 0, "..");

    buffer_t buf(sizeof(btrfs_dir_item) + sizeof(default_subvol) - 1);
    auto& di = *(btrfs_dir_item*)buf.data();
    auto* name = (char*)&di + sizeof(btrfs_dir_item);

    di.location.objectid = BTRFS_FS_TREE_OBJECTID;
    di.location.type = btrfs_key_type::ROOT_ITEM;
    di.location.offset = 0xffffffffffffffff;
    di.transid = 0;
    di.data_len = 0;
    di.name_len = sizeof(default_subvol) - 1;
    di.type = btrfs_dir_item_type::dir;
    memcpy(name, default_subvol, sizeof(default_subvol) - 1);

    add_item_move(root_root, BTRFS_ROOT_TREE_DIR_OBJECTID, btrfs_key_type::DIR_ITEM, default_hash, buf);
}

static void add_subvol_uuid(root& r) {
    add_item(r, *(uint64_t*)&subvol_uuid, btrfs_key_type::SUBVOL_UUID, *(uint64_t*)&subvol_uuid.uuid[sizeof(uint64_t)],
             &image_subvol_id, sizeof(image_subvol_id));
}

static void update_dir_sizes(root& r) {
    for (auto& it : r.items) {
        if (it.first.type == btrfs_key_type::INODE_ITEM && r.dir_size.count(it.first.objectid) != 0) {
            auto& ii = *(btrfs_inode_item*)it.second.data();

            // FIXME - would it speed things up if we removed the entry from dir_size map here?

            ii.size = r.dir_size.at(it.first.objectid);
        }
    }
}

static void convert(ntfs& dev, btrfs_compression_type compression,
                    enum btrfs_csum_type csum_type, bool nocsum) {
    uint32_t sector_size = 0x1000; // FIXME
    uint64_t cluster_size = (uint64_t)dev.boot_sector->BytesPerSector * (uint64_t)dev.boot_sector->SectorsPerCluster;
    runs_t runs;

    static const uint64_t image_inode = 0x101;

    if (cluster_size % sector_size != 0)
        throw formatted_error("Cluster size {} is not a multiple of sector size {}.", cluster_size, sector_size);

    if (cluster_size > 1048576)
        throw formatted_error("Unsupported cluster size {}.", cluster_size);

    {
        default_random_engine generator;

        generator.seed((unsigned int)chrono::high_resolution_clock::now().time_since_epoch().count());

        fs_uuid = generate_uuid(generator);
        chunk_uuid = generate_uuid(generator);
        dev_uuid = generate_uuid(generator);
        subvol_uuid = generate_uuid(generator);
    }

    device_size = orig_device_size = dev.boot_sector->TotalSectors * dev.boot_sector->BytesPerSector;

    if (device_size % sector_size != 0) {
        device_size -= device_size % sector_size;
        reloc_last_sector = true;
    }

    if (device_size < reserved_area)
        throw formatted_error("Device too small for conversion.");

    space_list.emplace_back(reserved_area, device_size);

    ntfs_file bitmap(dev, NTFS_BITMAP_INODE);

    auto bmpdata = bitmap.read();

    create_data_chunks(dev, bmpdata);

    roots.emplace_back(BTRFS_ROOT_TREE_OBJECTID);
    root& root_root = roots.back();

    roots.emplace_back(BTRFS_EXTENT_TREE_OBJECTID);
    root& extent_root = roots.back();

    roots.emplace_back(BTRFS_CHUNK_TREE_OBJECTID);
    root& chunk_root = roots.back();

    add_dev_item(chunk_root);

    roots.emplace_back(BTRFS_DEV_TREE_OBJECTID);
    root& devtree_root = roots.back();

    add_dev_stats(devtree_root);

    roots.emplace_back(BTRFS_FS_TREE_OBJECTID);
    root& fstree_root = roots.back();

    populate_fstree(fstree_root);

    roots.emplace_back(BTRFS_DATA_RELOC_TREE_OBJECTID);
    populate_fstree(roots.back());

    roots.emplace_back(BTRFS_CSUM_TREE_OBJECTID);
    root& csum_root = roots.back();

    root& image_subvol = add_image_subvol(root_root, fstree_root);

    parse_data_bitmap(dev, bmpdata, runs);

    // make sure runs don't go beyond end of device

    while (!runs.empty() && (runs.rbegin()->second.back().offset * cluster_size) + (runs.rbegin()->second.back().length * cluster_size) > device_size) {
        auto& r = runs.rbegin()->second;

        if (r.back().offset * cluster_size >= orig_device_size) {
            r.pop_back();

            if (r.empty())
                runs.erase(prev(runs.end()));
        } else {
            uint64_t len = orig_device_size - (r.back().offset * cluster_size);

            if (len % cluster_size)
                r.back().length = (len / cluster_size) + 1;
            else
                r.back().length = len / cluster_size;

            break;
        }
    }

    protect_superblocks(dev, runs);

    calc_used_space(runs, dev.boot_sector->BytesPerSector * dev.boot_sector->SectorsPerCluster);

    auto mftbmp = dev.mft->read(0, 0, ntfs_attribute::BITMAP);

    {
        ntfs_file secure(dev, NTFS_SECURE_INODE);

        create_inodes(fstree_root, mftbmp, dev, runs, secure, compression, nocsum);
    }

    print("Mapped {} inodes directly.\n", mapped_inodes);
    print("Rewrote {} inodes.\n", rewritten_inodes);
    print("Inlined {} inodes.\n", inline_inodes);

    create_image(image_subvol, dev, runs, image_inode, nocsum);

    roots.emplace_back(BTRFS_UUID_TREE_OBJECTID);
    add_subvol_uuid(roots.back());

    create_data_extent_items(extent_root, runs, dev.boot_sector->BytesPerSector * dev.boot_sector->SectorsPerCluster,
                             image_subvol.id, image_inode);

    print("Updating directory sizes\n");

    for (auto& r : roots) {
        if (!r.dir_size.empty())
            update_dir_sizes(r);
    }

    if (!nocsum)
        calc_checksums(csum_root, runs, dev, csum_type);

    populate_root_root(root_root);

    for (auto& r : roots) {
        if (r.id != BTRFS_EXTENT_TREE_OBJECTID && r.id != BTRFS_CHUNK_TREE_OBJECTID && r.id != BTRFS_DEV_TREE_OBJECTID)
            r.create_trees(extent_root, csum_type);
    }

    do {
        bool extents_changed = false;

        chunks_changed = false;

        for (auto& c : chunks) {
            if (!c.added) {
                add_chunk(chunk_root, devtree_root, extent_root, c);
                c.added = true;
            }
        }

        for (auto& r : roots) {
            if (r.id == BTRFS_EXTENT_TREE_OBJECTID || r.id == BTRFS_CHUNK_TREE_OBJECTID || r.id == BTRFS_DEV_TREE_OBJECTID) {
                r.old_addresses.swap(r.addresses);
                r.addresses.clear();

                // FIXME - unallocate metadata and changed used value in chunks
                r.metadata_size -= r.trees.size() * tree_size;
                r.trees.clear();

                r.allocations_done = false;
                r.create_trees(extent_root, csum_type);

                if (r.allocations_done)
                    extents_changed = true;
            }
        }

        if (!chunks_changed && !extents_changed)
            break;
    } while (true);

    // update tree addresses and levels in-place in root 1
    update_root_root(root_root, csum_type);

    // update used value in BLOCK_GROUP_ITEMs
    update_extent_root(extent_root, csum_type);

    // update bytes_used in DEV_ITEM in root 3
    update_chunk_root(chunk_root, csum_type);

    for (auto& r : roots) {
        r.write_trees(dev);
    }

    write_superblocks(dev, chunk_root, root_root, compression, csum_type);

    clear_first_cluster(dev);
}

#if defined(__i386__) || defined(__x86_64__)
static void check_cpu() noexcept {
#ifndef _MSC_VER
    unsigned int cpuInfo[4];

    __get_cpuid(1, &cpuInfo[0], &cpuInfo[1], &cpuInfo[2], &cpuInfo[3]);

    if (cpuInfo[2] & bit_SSE4_2)
        calc_crc32c = calc_crc32c_hw;
#else
    int cpuInfo[4];

    __cpuid(cpuInfo, 1);

    if (cpuInfo[2] & (1 << 20))
        calc_crc32c = calc_crc32c_hw;
#endif
}
#endif

static btrfs_compression_type parse_compression_type(string_view s) {
    if (s == "none")
        return btrfs_compression_type::none;
    else if (s == "zlib")
        return btrfs_compression_type::zlib;
    else if (s == "lzo")
        return btrfs_compression_type::lzo;
    else if (s == "zstd")
        return btrfs_compression_type::zstd;
    else
        throw formatted_error("Unrecognized compression type {}.", s);
}

static enum btrfs_csum_type parse_csum_type(string_view s) {
    if (s == "crc32c")
        return btrfs_csum_type::crc32c;
    else if (s == "xxhash")
        return btrfs_csum_type::xxhash;
    else if (s == "sha256")
        return btrfs_csum_type::sha256;
    else if (s == "blake2")
        return btrfs_csum_type::blake2;
    else
        throw formatted_error("Unrecognized hash type {}.", s);
}

int main(int argc, char* argv[]) {
    enum option_values {
        OPTION_HELP,
        OPTION_VERSION,
    };

    static const option options[] = {
        { "compress", required_argument, nullptr, 'c' },
        { "hash", required_argument, nullptr, 'h' },
        { "rollback", no_argument, nullptr, 'r' },
        { "no-datasum", no_argument, nullptr, 'd' },
        { "help", no_argument, nullptr, OPTION_HELP },
        { "version", no_argument, nullptr, OPTION_VERSION },
        { nullptr, 0, nullptr, 0 }
    };

    try {
        string fn;
        btrfs_compression_type compression;
        enum btrfs_csum_type csum_type;
        bool do_rollback = false, nocsum = false;

#ifdef WITH_ZSTD
        compression = btrfs_compression_type::zstd;
#elif defined(WITH_LZO)
        compression = btrfs_compression_type::lzo;
#elif defined(WITH_ZLIB)
        compression = btrfs_compression_type::zlib;
#else
        compression = btrfs_compression_type::none;
#endif

        csum_type = btrfs_csum_type::crc32c;

        while (true) {
            int index;
            auto c = getopt_long(argc, argv, "c:h:rd", options, &index);

            if (c == -1)
                break;

            switch (c) {
                case 'c':
                    compression = parse_compression_type(optarg);
                break;

                case 'h':
                    csum_type = parse_csum_type(optarg);
                break;

                case 'r':
                    do_rollback = true;
                break;

                case 'd':
                    nocsum = true;
                break;

                case OPTION_HELP:
                    print(R"(Usage: ntfs2btrfs [OPTION]... device
Convert an NTFS filesystem to Btrfs.

  -c, --compress=ALGO        recompress compressed files; ALGO can be 'zlib',
                               'lzo', 'zstd', or 'none'.
  -h, --hash=ALGO            checksum algorithm to use; ALGO can be 'crc32c'
                                (default), 'xxhash', 'sha256', or 'blake2'
  -r, --rollback             rollback to the original filesystem
  -d, --no-datasum           disable data checksums
)");
                    return 1;

                case OPTION_VERSION:
                    print("ntfs2btrfs " PROJECT_VER "\n");
                    return 1;

                case '?':
                    return 1;
            }
        }

        if (argc == optind)
            throw runtime_error("No device given.");

        if (argc > optind + 1)
            throw runtime_error("Multiple devices given.");

        fn = argv[optind];

#if defined(__i386__) || defined(__x86_64__)
        check_cpu();
#endif

        if (do_rollback) {
            rollback(fn);
            return 0;
        }

        if (nocsum && compression != btrfs_compression_type::none) {
            compression = btrfs_compression_type::none;
            print("Disabling compression as it requires checksums to be enabled.\n");
        } else {
#ifndef WITH_ZLIB
            if (compression == btrfs_compression_type::zlib)
                throw runtime_error("Zlib compression not compiled in.");
#endif

#ifndef WITH_LZO
            if (compression == btrfs_compression_type::lzo)
                throw runtime_error("LZO compression not compiled in.");
#endif

#ifndef WITH_ZSTD
            if (compression == btrfs_compression_type::zstd)
                throw runtime_error("Zstd compression not compiled in.");
#endif

            switch (compression) {
                case btrfs_compression_type::zlib:
                    print("Using Zlib compression.\n");
                    break;

                case btrfs_compression_type::lzo:
                    print("Using LZO compression.\n");
                    break;

                case btrfs_compression_type::zstd:
                    print("Using Zstd compression.\n");
                    break;

                case btrfs_compression_type::none:
                    print("Not using compression.\n");
                    break;
            }
        }

        switch (csum_type) {
            case btrfs_csum_type::crc32c:
                print("Using CRC32C for checksums.\n");
                break;

            case btrfs_csum_type::xxhash:
                print("Using xxHash for checksums.\n");
                break;

            case btrfs_csum_type::sha256:
                print("Using SHA256 for checksums.\n");
                break;

            case btrfs_csum_type::blake2:
                print("Using Blake2 for checksums.\n");
                break;
        }

        if (nocsum)
            print("Not calculating checksums.\n");

        ntfs dev(fn);

        convert(dev, compression, csum_type, nocsum);
    } catch (const exception& e) {
        cerr << e.what() << endl;
        return 1;
    }

    return 0;
}
