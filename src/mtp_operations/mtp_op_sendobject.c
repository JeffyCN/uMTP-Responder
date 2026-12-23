/*
 * uMTP Responder
 * Copyright (c) 2018 - 2026 Viveris Technologies
 *
 * uMTP Responder is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public
 * License as published by the Free Software Foundation; either
 * version 3.0 of the License, or (at your option) any later version.
 *
 * uMTP Responder is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
 * General Public License version 3 for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with uMTP Responder; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301  USA
 */

/**
 * @file   mtp_op_sendobject.c
 * @brief  send object operation.
 * @author Jean-François DEL NERO <Jean-Francois.DELNERO@viveris.fr>
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "buildconf.h"

#include <errno.h>
#include <inttypes.h>
#include <pthread.h>
#include <unistd.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/stat.h>

#include "logs_out.h"

#include "mtp.h"
#include "mtp_helpers.h"
#include "mtp_constant.h"
#include "mtp_operations.h"

#include "usb_gadget_fct.h"

static int write_all(int fd, const unsigned char * buf, int len)
{
	int written = 0;
	ssize_t ret;

	while( written < len )
	{
		ret = write(fd, buf + written, (size_t)(len - written));
		if( ret < 0 )
		{
			if( errno == EINTR )
				continue;
			return -1;
		}
		if( ret == 0 )
			return -1;
		written += (int)ret;
	}

	return written;
}

uint32_t mtp_op_SendObject(mtp_ctx * ctx,MTP_PACKET_HEADER * mtp_packet_hdr, int * size,uint32_t * ret_params, int * ret_params_size)
{
	uint32_t response_code;
	fs_entry * entry;
	unsigned char * tmp_ptr;
	int file;
	int flags;
	mode_t mode;
	int sz;
	mtp_size remaining;
	mtp_offset written_total;
	off64_t end_off;
	int unknown_size;
	int write_err;
	int read_err;
	int saved_errno;
#ifdef __linux__
	int fallocated;
#endif
	int need_more;
	int full_read;
	int to_write;
	int cmd_rd_max;
	int rd_req;

	if(!ctx->fs_db)
		return MTP_RESPONSE_SESSION_NOT_OPEN;

	if( pthread_mutex_lock( &ctx->inotify_mutex ) )
		return MTP_RESPONSE_GENERAL_ERROR;

	response_code = MTP_RESPONSE_GENERAL_ERROR;

	if( mtp_packet_hdr->code == MTP_OPERATION_SEND_PARTIAL_OBJECT && mtp_packet_hdr->operation == MTP_CONTAINER_TYPE_COMMAND )
	{
		ctx->SendObjInfoHandle = peek(mtp_packet_hdr, sizeof(MTP_PACKET_HEADER), 4);         // Get param 1 - Object handle
		ctx->SendObjInfoOffset = peek64(mtp_packet_hdr, sizeof(MTP_PACKET_HEADER) + 4, 8);   // Get param 2 - Offset in bytes
		ctx->SendObjInfoSize = peek(mtp_packet_hdr, sizeof(MTP_PACKET_HEADER) + 12, 4);      // Get param 3 - Max size in bytes
	}

	if( ctx->SendObjInfoHandle != 0xFFFFFFFF )
	{
		switch(mtp_packet_hdr->operation)
		{
			case MTP_CONTAINER_TYPE_DATA:
				entry = get_entry_by_handle(ctx->fs_db, ctx->SendObjInfoHandle);
				if(entry)
				{
					response_code = MTP_RESPONSE_GENERAL_ERROR;

					if( check_handle_access( ctx, entry, 0x00000000, 1, &response_code) )
					{
						pthread_mutex_unlock( &ctx->inotify_mutex );

						return response_code;
					}

					if( mtp_packet_hdr->code == MTP_OPERATION_SEND_PARTIAL_OBJECT )
					{
						flags = O_RDWR | O_LARGEFILE;
						mode = 0;
					}
					else
					{
						flags = O_CREAT | O_WRONLY | O_TRUNC | O_LARGEFILE;
						mode = S_IRUSR | S_IWUSR | S_IRGRP | S_IWGRP | S_IROTH | S_IWOTH;
					}

					file = entry_open(ctx->fs_db, entry, flags, mode);

					if( file != -1 )
					{
						ctx->transferring_file_data = 1;

						lseek64(file, ctx->SendObjInfoOffset, SEEK_SET);

						remaining = ctx->SendObjInfoSize;
						written_total = 0;
						unknown_size = 0;
						write_err = 0;
						read_err = 0;
						saved_errno = 0;
#ifdef __linux__
						fallocated = 0;
#endif
						need_more = 0;
						full_read = 0;

						if( mtp_packet_hdr->code != MTP_OPERATION_SEND_PARTIAL_OBJECT )
						{
							if( remaining == (mtp_size)0xFFFFFFFF )
							{
								unknown_size = 1;
							}
							else if( remaining == 0 && mtp_packet_hdr->length > sizeof(MTP_PACKET_HEADER) )
							{
								if( mtp_packet_hdr->length == 0xFFFFFFFF )
									unknown_size = 1;
								else
									remaining = (mtp_size)mtp_packet_hdr->length - (mtp_size)sizeof(MTP_PACKET_HEADER);
							}

#ifdef __linux__
							if( !unknown_size && ctx->SendObjInfoOffset >= 0 &&
							    remaining > 0 && remaining < (mtp_size)0xFFFFFFFF )
							{
								if( fallocate64(file, 0, (off64_t)ctx->SendObjInfoOffset, (off64_t)remaining) == 0 )
									fallocated = 1;
							}
#endif
						}

						cmd_rd_max = mtp_cmd_rd_size(ctx);
						sz = *size - (int)sizeof(MTP_PACKET_HEADER);
						full_read = (*size >= cmd_rd_max);
						tmp_ptr = ((unsigned char*)mtp_packet_hdr) ;
						tmp_ptr += sizeof(MTP_PACKET_HEADER);

						if( sz > 0 )
						{
							to_write = (!unknown_size && (mtp_size)sz > remaining) ? (int)remaining : sz;
							if( to_write > 0 && write_all(file, tmp_ptr, to_write) < 0 )
							{
								saved_errno = errno;
								write_err = 1;
								PRINT_ERROR("mtp_op_SendObject : write failed (%m)");
							}
							else
							{
								written_total += to_write;
								if( !unknown_size )
									remaining -= to_write;
							}
						}

						if( !write_err && !ctx->cancel_req )
						{
							if( !unknown_size )
								need_more = (remaining > 0) || full_read;
							else
								need_more = full_read ||
									    (sz == 0 && mtp_packet_hdr->length > sizeof(MTP_PACKET_HEADER));
						}

						tmp_ptr = ctx->rdbuffer2;
						while( need_more && !ctx->cancel_req && !write_err && !read_err )
						{
							rd_req = (!unknown_size && remaining <= (mtp_size)cmd_rd_max)
								 ? cmd_rd_max
								 : ctx->usb_rd_buffer_max_size;

							errno = 0;
							sz = read_usb(ctx->usb_ctx, ctx->rdbuffer2, rd_req);

							if( sz < 0 )
							{
								if( !ctx->cancel_req )
								{
									if( errno == EINTR )
										continue;
									read_err = 1;
									PRINT_ERROR("mtp_op_SendObject : read_usb failed (%m)");
								}
								break;
							}

							if( sz == 0 )
							{
								if( !unknown_size && remaining > 0 )
									read_err = 1;
								break;
							}

							if( !unknown_size && remaining == 0 )
							{
								read_err = 1;
								break;
							}

							full_read = (sz == rd_req);
							to_write = (!unknown_size && (mtp_size)sz > remaining) ? (int)remaining : sz;
							if( write_all(file, tmp_ptr, to_write) < 0 )
							{
								saved_errno = errno;
								write_err = 1;
								PRINT_ERROR("mtp_op_SendObject : write failed (%m)");
								break;
							}

							written_total += to_write;
							if( !unknown_size )
							{
								remaining -= to_write;
								need_more = (remaining > 0) || full_read;
							}
							else
							{
								need_more = full_read;
							}
						}

						if( !unknown_size )
							ctx->SendObjInfoSize = remaining;

#ifdef __linux__
						if( fallocated && (write_err || read_err || ctx->cancel_req) )
						{
							if( ftruncate64(file, (off64_t)(ctx->SendObjInfoOffset + written_total)) != 0 )
								PRINT_WARN("mtp_op_SendObject : ftruncate failed (%m)");
						}
#endif

						end_off = lseek64(file, 0, SEEK_END);
						if( end_off >= 0 )
							entry->size = end_off;

						ctx->transferring_file_data = 0;

						if( mtp_packet_hdr->code != MTP_OPERATION_SEND_PARTIAL_OBJECT )
							entry_close(ctx->fs_db, entry);

						if(ctx->cancel_req)
						{
							ctx->cancel_req = 0;

							pthread_mutex_unlock( &ctx->inotify_mutex );

							return MTP_RESPONSE_NO_RESPONSE;
						}

						if( write_err )
							response_code = (saved_errno == ENOSPC) ? MTP_RESPONSE_STORAGE_FULL : MTP_RESPONSE_GENERAL_ERROR;
						else if( read_err )
							response_code = MTP_RESPONSE_INCOMPLETE_TRANSFER;
						else
							response_code = MTP_RESPONSE_OK;
					}
				}
				else
				{
					response_code = MTP_RESPONSE_INVALID_OBJECT_HANDLE;
				}
			break;
			case MTP_CONTAINER_TYPE_COMMAND:
				PRINT_DEBUG("SEND_OBJECT : Handle 0x%.8x, Offset 0x%"SIZEHEX", Size 0x%"SIZEHEX,ctx->SendObjInfoHandle,ctx->SendObjInfoOffset,ctx->SendObjInfoSize);

				if( check_handle_access( ctx, NULL, ctx->SendObjInfoHandle, 1, &response_code) )
				{
					pthread_mutex_unlock( &ctx->inotify_mutex );

					return response_code;
				}

				// no response to send, wait for the data...
				response_code = MTP_RESPONSE_NO_RESPONSE;
			break;
			default:
			break;
		}
	}
	else
	{
		PRINT_WARN("MTP_OPERATION_SEND_OBJECT ! : Invalid Handle (0x%.8X)", ctx->SendObjInfoHandle);

		response_code = MTP_RESPONSE_INVALID_OBJECT_HANDLE;
	}

	if( pthread_mutex_unlock( &ctx->inotify_mutex ) )
	{
		response_code = MTP_RESPONSE_GENERAL_ERROR;
	}

	return response_code;
}
