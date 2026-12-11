format ELF64 executable 3
entry start

macro syscalls [name, num] {
forward
	SYS_#name = num
}

macro consts [name, val] {
forward
	name = val
}

macro def_struct name, [fname, ftype] {
common
	virtual at 0
forward
	name#.#fname = $
	ftype
common
	sizeof.#name = $
	end virtual
}

macro def_frame name, [vname, vtype] {
common
	virtual at 0
forward
	vtype
	name#.#vname = -$
common
	sizeof.#name = $
	end virtual
}

struc lstr [parts] {
common
	.	db	parts
	.len = $ - .
}

struc zstr [parts] {
common
	.	db	parts, 0
	.len = $ - . - 1
}

macro def_prefix_table label_name, [pfx] {
common
	label_name:
forward
	local	s, e
	db	e - s
s:
	db	pfx
e:
common
	db	0
}

macro gen_lower_table label_name {
	label_name:
	repeat 256
		if (% - 1) >= 'A' & (% - 1) <= 'Z'
			db	(% - 1) + 32
		else
			db	(% - 1)
		end if
	end repeat
}

macro gen_delim_table label_name {
	label_name:
	repeat 256
		if (% - 1) = ' ' | (% - 1) = '.' | (% - 1) = '_' | (% - 1) = '-'
			db	1
		else
			db	0
		end if
	end repeat
}

macro __set_arg_mov reg64, reg32, val {
	if val eq 0
		xor	reg32, reg32
	else if ~ val eq reg64 & ~ val eq reg32
		mov	reg64, val
	end if
}

macro __set_arg reg64, reg32, val {
	local	done
	done = 0
	match =addr mem, val \{
		lea	reg64, [mem]
		done = 1
	\}
	if done = 0
		__set_arg_mov	reg64, reg32, val
	end if
}

macro sys nr, a1, a2, a3, a4, a5, a6 {
	match any, a1 \{ __set_arg rdi, edi, any \}
	match any, a2 \{ __set_arg rsi, esi, any \}
	match any, a3 \{ __set_arg rdx, edx, any \}
	match any, a4 \{ __set_arg r10, r10d, any \}
	match any, a5 \{ __set_arg r8, r8d, any \}
	match any, a6 \{ __set_arg r9, r9d, any \}
	__set_arg	rax, eax, nr
	syscall
}

macro ccall fn, a1, a2, a3, a4 {
	match any, a1 \{ __set_arg rdi, edi, any \}
	match any, a2 \{ __set_arg rsi, esi, any \}
	match any, a3 \{ __set_arg rdx, edx, any \}
	match any, a4 \{ __set_arg rcx, ecx, any \}
	call	fn
}

macro __emit_pops [reg] {
reverse
	if ~ reg eq
		pop	reg
	end if
}

macro proc name, frame_sz, [reg] {
common
	name:
	push	rbp
	mov	rbp, rsp
	__proc_nregs = 0
forward
	if ~ reg eq
		__proc_nregs = __proc_nregs + 1
	end if
common
	__proc_frame = (((frame_sz) + (__proc_nregs * 8) + 15) and -16) - (__proc_nregs * 8)
	if __proc_frame > 0
		sub	rsp, __proc_frame
	end if
forward
	if ~ reg eq
		push	reg
	end if
common
	__proc_saved equ reg
}

macro endp {
	match regs, __proc_saved \{
		__emit_pops	regs
	\}
	restore	__proc_saved
	if __proc_frame > 0
		add	rsp, __proc_frame
	end if
	pop	rbp
	ret
}

macro acquire mtx {
	__cur_mtx equ mtx
	ccall	mutex_lock, mtx
}

macro release {
	match m, __cur_mtx \{
		ccall	mutex_unlock, m
	\}
}

macro futex_wait target, val {
	sys	SYS_FUTEX, target, FUTEX_WAIT_PRIVATE, val, 0, 0, 0
}

macro futex_wake target, cnt {
	sys	SYS_FUTEX, target, FUTEX_WAKE_PRIVATE, cnt, 0, 0, 0
}

macro write_lit fd, sym {
	ccall	write_all, fd, sym, sym#.len
}

macro die_msg sym, code {
	write_lit	2, sym
	sys	SYS_EXIT_GROUP, code
}

macro emit_lit sym {
	mov	esi, sym
	mov	ecx, sym#.len
	rep	movsb
}

macro cli_flag arg_reg, str_sym, flag_var, next_lbl, miss_lbl {
	ccall	str_eq, arg_reg, str_sym
	test	eax, eax
	jz	miss_lbl
	mov	byte [flag_var], 1
	jmp	next_lbl
}

syscalls \
	READ,			0, \
	WRITE,			1, \
	CLOSE,			3, \
	STAT,			4, \
	MMAP,			9, \
	MUNMAP,			11, \
	MREMAP,			25, \
	CLONE,			56, \
	EXIT,			60, \
	GETCWD,			79, \
	FUTEX,			202, \
	SCHED_GETAFFINITY,	204, \
	GETDENTS64,		217, \
	EXIT_GROUP,		231, \
	OPENAT,			257, \
	NEWFSTATAT,		262

consts \
	PROT_RW,		3, \
	MAP_PRIV_ANON,		22h, \
	MREMAP_MAYMOVE,		1, \
	CLONE_FLAGS,		50F00h, \
	FUTEX_WAIT_PRIVATE,	128, \
	FUTEX_WAKE_PRIVATE,	129, \
	AT_FDCWD,		-100, \
	AT_SYMLINK_NOFOLLOW,	100h, \
	O_DIR_FLAGS,		90000h, \
	O_FILE_FLAGS,		80000h, \
	S_IFMT,			0F000h, \
	S_IFDIR,		4000h, \
	S_IFREG,		8000h, \
	MAX_PATH,		4096, \
	QSLAB_COUNT,		256, \
	ARENA_SIZE,		1048576, \
	THREAD_STACK_SIZE,	262144, \
	MAX_THREADS,		64, \
	MAX_CONTENT_SIZE,	4194304, \
	DIR_BUF_SIZE,		32768

def_struct Stat64, \
	st_dev,		rq 1, \
	st_ino,		rq 1, \
	st_nlink,	rq 1, \
	st_mode,	rd 1, \
	st_uid,		rd 1, \
	st_gid,		rd 1, \
	pad0,		rd 1, \
	st_rdev,	rq 1, \
	st_size,	rq 1, \
	st_blksize,	rq 1, \
	st_blocks,	rq 1, \
	reserved,	rb 72

def_struct Dirent64, \
	d_ino,		rq 1, \
	d_off,		rq 1, \
	d_reclen,	rw 1, \
	d_type,		rb 1, \
	d_name,		rb 1

def_struct Result, \
	score,		rq 1, \
	path_ptr,	rq 1

def_struct QNode, \
	next,		rq 1, \
	len,		rq 1, \
	path,		rb MAX_PATH

QSLAB_SIZE = QSLAB_COUNT * sizeof.QNode

def_frame WF, \
	content_buf,	rq 1, \
	dir_fd,		rq 1, \
	dir_len,	rq 1, \
	nread,		rq 1, \
	bpos,		rq 1, \
	stat_buf,	rb sizeof.Stat64, \
	dir_path,	rb MAX_PATH, \
	full_path,	rb MAX_PATH, \
	lower_buf,	rb MAX_PATH, \
	dents_buf,	rb DIR_BUF_SIZE

def_frame ED, \
	dp_prev,	rd 257, \
	dp_curr,	rd 257

def_frame AffFrame, \
	mask,		rb 128

segment readable

msg_usage	lstr	'Использование: ./search <запрос> <путь>... [--fuzzy] [--content] [--type file|dir] [--ext cpp] [--limit N]', 10
msg_empty	lstr	'Пустой поисковый запрос', 10
msg_type	lstr	'Неверный тип', 10
msg_limit	lstr	'Неверный лимит', 10
msg_unk		lstr	'Неизвестный параметр: '
msg_noacc	lstr	'Нет доступа: '
msg_nopath	lstr	'Нет доступных путей для поиска', 10
msg_vis		lstr	'Посещено: '
msg_mat		lstr	' | Найдено: '
msg_sho		lstr	' | Показано: '
ansi_red	lstr	27, '[31m'
ansi_wht	lstr	27, '[37m'
ansi_rst	lstr	27, '[0m'
star_str	lstr	'★'
nl_char		lstr	10

opt_str_fuzzy	zstr	'--fuzzy'
opt_str_content	zstr	'--content'
opt_str_type	zstr	'--type'
opt_str_ext	zstr	'--ext'
opt_str_limit	zstr	'--limit'
val_file	zstr	'file'
val_dir		zstr	'dir'

def_prefix_table	excl_prefixes, '/proc', '/sys', '/dev', '/run'
gen_lower_table		lower_tbl
gen_delim_table		delim_tbl

segment readable executable

start:
	mov	rbx, qword [rsp]
	lea	r12, [rsp + 8]
	mov	qword [result_limit], 100
	cmp	rbx, 3
	jae	.args_ok
	die_msg	msg_usage, 2

.args_ok:
	ccall	copy_lower_z, qword [r12 + 8], query_buf, MAX_PATH
	mov	qword [query_len], rax
	test	rax, rax
	jnz	.parse_init
	die_msg	msg_empty, 2

.parse_init:
	mov	r13, 2

.parse_loop:
	cmp	r13, rbx
	jae	.parse_done
	mov	r14, qword [r12 + r13 * 8]

	cli_flag	r14, opt_str_fuzzy, opt_fuzzy, .parse_next, .chk_content

.chk_content:
	cli_flag	r14, opt_str_content, opt_content, .parse_next, .chk_type

.chk_type:
	lea	rax, [r13 + 1]
	cmp	rax, rbx
	jae	.chk_unknown
	ccall	str_eq, r14, opt_str_type
	test	eax, eax
	jz	.chk_ext
	inc	r13
	mov	r15, qword [r12 + r13 * 8]
	ccall	str_eq, r15, val_file
	test	eax, eax
	jz	.chk_type_dir
	mov	byte [opt_type], 1
	jmp	.parse_next

.chk_type_dir:
	ccall	str_eq, r15, val_dir
	test	eax, eax
	jz	.bad_type
	mov	byte [opt_type], 2
	jmp	.parse_next

.bad_type:
	die_msg	msg_type, 2

.chk_ext:
	ccall	str_eq, r14, opt_str_ext
	test	eax, eax
	jz	.chk_limit
	inc	r13
	mov	r15, qword [r12 + r13 * 8]
	movzx	eax, byte [r15]
	test	al, al
	jnz	.ext_nonempty
	mov	qword [ext_len], 0
	mov	byte [ext_buf], 0
	jmp	.parse_next

.ext_nonempty:
	cmp	al, '.'
	je	.ext_has_dot
	mov	byte [ext_buf], '.'
	ccall	copy_lower_z, r15, ext_buf + 1, MAX_PATH - 1
	inc	rax
	mov	qword [ext_len], rax
	jmp	.parse_next

.ext_has_dot:
	ccall	copy_lower_z, r15, ext_buf, MAX_PATH
	mov	qword [ext_len], rax
	jmp	.parse_next

.chk_limit:
	ccall	str_eq, r14, opt_str_limit
	test	eax, eax
	jz	.chk_unknown
	inc	r13
	mov	r15, qword [r12 + r13 * 8]
	ccall	parse_u64, r15
	test	edx, edx
	jz	.bad_limit
	test	rax, rax
	jz	.bad_limit
	mov	qword [result_limit], rax
	jmp	.parse_next

.bad_limit:
	die_msg	msg_limit, 2

.chk_unknown:
	cmp	byte [r14], '-'
	jne	.parse_path
	cmp	byte [r14 + 1], '-'
	jne	.parse_path
	write_lit	2, msg_unk
	ccall	str_len, r14
	ccall	write_all, 2, r14, rax
	write_lit	2, nl_char
	sys	SYS_EXIT_GROUP, 2

.parse_path:
	cmp	byte [r14], '/'
	je	.path_abs
	sys	SYS_GETCWD, root_tmp1, MAX_PATH
	test	rax, rax
	jle	.path_noacc
	dec	rax
	cmp	rax, MAX_PATH - 2
	jae	.path_noacc
	lea	rdi, [root_tmp1 + rax]
	mov	byte [rdi], '/'
	inc	rdi
	inc	rax
	mov	rsi, r14
.cat_rel:
	cmp	rax, MAX_PATH - 1
	jae	.path_noacc
	mov	dl, byte [rsi]
	mov	byte [rdi], dl
	test	dl, dl
	jz	.do_norm
	inc	rdi
	inc	rsi
	inc	rax
	jmp	.cat_rel

.path_abs:
	mov	edi, root_tmp1
	mov	rsi, r14
	xor	eax, eax
.cat_abs:
	cmp	rax, MAX_PATH - 1
	jae	.path_noacc
	mov	dl, byte [rsi]
	mov	byte [rdi], dl
	test	dl, dl
	jz	.do_norm
	inc	rdi
	inc	rsi
	inc	rax
	jmp	.cat_abs

.do_norm:
	ccall	normalize_path, root_tmp1, root_tmp2
	mov	r15, rax
	sys	SYS_STAT, root_tmp2, stat_tmp
	test	eax, eax
	jnz	.path_noacc
	ccall	queue_push, root_tmp2, r15
	jmp	.parse_next

.path_noacc:
	write_lit	2, msg_noacc
	ccall	str_len, r14
	ccall	write_all, 2, r14, rax
	write_lit	2, nl_char

.parse_next:
	inc	r13
	jmp	.parse_loop

.parse_done:
	cmp	qword [pending], 0
	jne	.start_workers
	die_msg	msg_nopath, 2

.start_workers:
	call	get_cpu_count
	mov	r13, rax
	cmp	r13, 1
	ja	.spawn_threads
	call	worker_body
	jmp	.sort_and_print

.spawn_threads:
	mov	dword [active_workers], 1
	xor	r14d, r14d
	xor	r15d, r15d

.spawn_loop:
	cmp	r15, r13
	jae	.spawn_done
	sys	SYS_MMAP, 0, THREAD_STACK_SIZE, PROT_RW, MAP_PRIV_ANON, -1, 0
	test	rax, rax
	js	.spawn_done
	lea	rbx, [rax + THREAD_STACK_SIZE]
	lock	inc dword [active_workers]
	sys	SYS_CLONE, CLONE_FLAGS, rbx, 0, 0, 0
	test	rax, rax
	jz	worker_thread_entry
	js	.clone_failed
	inc	r14
	inc	r15
	jmp	.spawn_loop

.clone_failed:
	lock	dec dword [active_workers]

.spawn_done:
	lock	dec dword [active_workers]
	test	r14, r14
	jnz	.wait_workers
	call	worker_body
	jmp	.sort_and_print

.wait_workers:
	mov	edx, dword [active_workers]
	test	edx, edx
	jz	.sort_and_print
	futex_wait	active_workers, rdx
	jmp	.wait_workers

.sort_and_print:
	ccall	heapsort_results, qword [results_ptr], qword [results_count]

	mov	r13, qword [results_count]
	mov	rax, qword [result_limit]
	cmp	rax, r13
	cmovb	r13, rax
	xor	r14d, r14d

.print_loop:
	cmp	r14, r13
	jae	.print_stats
	mov	rax, qword [results_ptr]
	mov	rdx, r14
	shl	rdx, 4
	mov	r15, qword [rax + rdx + Result.path_ptr]
	mov	edi, out_buf
	emit_lit	ansi_red
	emit_lit	star_str
	emit_lit	ansi_rst
	mov	byte [rdi], ' '
	inc	rdi
	emit_lit	ansi_wht
	mov	rsi, r15
.copy_res_path:
	mov	al, byte [rsi]
	test	al, al
	jz	.copy_res_done
	mov	byte [rdi], al
	inc	rdi
	inc	rsi
	jmp	.copy_res_path

.copy_res_done:
	emit_lit	ansi_rst
	mov	byte [rdi], 10
	inc	rdi
	mov	rax, rdi
	sub	rax, out_buf
	ccall	write_all, 1, out_buf, rax
	inc	r14
	jmp	.print_loop

.print_stats:
	mov	edi, out_buf
	emit_lit	ansi_wht
	emit_lit	msg_vis
	mov	r12, rdi
	ccall	u64_to_dec, qword [visited], r12
	add	r12, rax
	mov	rdi, r12
	emit_lit	msg_mat
	mov	r12, rdi
	ccall	u64_to_dec, qword [matched], r12
	add	r12, rax
	mov	rdi, r12
	emit_lit	msg_sho
	mov	r12, rdi
	ccall	u64_to_dec, r13, r12
	add	r12, rax
	mov	rdi, r12
	emit_lit	ansi_rst
	mov	byte [rdi], 10
	inc	rdi
	mov	rax, rdi
	sub	rax, out_buf
	ccall	write_all, 2, out_buf, rax
	sys	SYS_EXIT_GROUP, 0

worker_thread_entry:
	call	worker_body
	lock	dec dword [active_workers]
	jnz	.exit_thr
	futex_wake	active_workers, 1
.exit_thr:
	sys	SYS_EXIT, 0

proc worker_body, sizeof.WF, rbx, r12, r13, r14, r15
	mov	qword [rbp + WF.content_buf], 0
	cmp	byte [opt_content], 0
	je	.work_loop
	sys	SYS_MMAP, 0, MAX_CONTENT_SIZE, PROT_RW, MAP_PRIV_ANON, -1, 0
	test	rax, rax
	js	.work_loop
	mov	qword [rbp + WF.content_buf], rax

.work_loop:
	ccall	queue_pop, addr rbp + WF.dir_path
	test	eax, eax
	jz	.worker_done
	mov	qword [rbp + WF.dir_len], rdx

	sys	SYS_OPENAT, AT_FDCWD, addr rbp + WF.dir_path, O_DIR_FLAGS, 0
	test	rax, rax
	js	.finish_dir
	mov	qword [rbp + WF.dir_fd], rax

.read_dents:
	sys	SYS_GETDENTS64, qword [rbp + WF.dir_fd], addr rbp + WF.dents_buf, DIR_BUF_SIZE
	test	rax, rax
	jle	.close_dir
	mov	qword [rbp + WF.nread], rax
	mov	qword [rbp + WF.bpos], 0

.next_dent:
	mov	rax, qword [rbp + WF.bpos]
	cmp	rax, qword [rbp + WF.nread]
	jge	.read_dents
	lea	r12, [rbp + WF.dents_buf + rax]
	movzx	edx, word [r12 + Dirent64.d_reclen]
	add	qword [rbp + WF.bpos], rdx
	lea	r13, [r12 + Dirent64.d_name]

	cmp	byte [r13], '.'
	jne	.not_dot
	cmp	byte [r13 + 1], 0
	je	.next_dent
	cmp	byte [r13 + 1], '.'
	jne	.not_dot
	cmp	byte [r13 + 2], 0
	je	.next_dent

.not_dot:
	lock	inc qword [visited]

	mov	rcx, qword [rbp + WF.dir_len]
	lea	rsi, [rbp + WF.dir_path]
	lea	rdi, [rbp + WF.full_path]
	mov	r14, rcx
	rep	movsb
	cmp	r14, 1
	jne	.add_slash
	cmp	byte [rbp + WF.dir_path], '/'
	je	.copy_dname
.add_slash:
	cmp	r14, MAX_PATH - 1
	jae	.next_dent
	mov	byte [rdi], '/'
	inc	rdi
	inc	r14
.copy_dname:
	mov	rsi, r13
.dname_loop:
	mov	al, byte [rsi]
	test	al, al
	jz	.dname_done
	cmp	r14, MAX_PATH - 1
	jae	.next_dent
	mov	byte [rdi], al
	inc	rdi
	inc	rsi
	inc	r14
	jmp	.dname_loop
.dname_done:
	mov	byte [rdi], 0

	sys	SYS_NEWFSTATAT, AT_FDCWD, addr rbp + WF.full_path, addr rbp + WF.stat_buf, AT_SYMLINK_NOFOLLOW
	test	eax, eax
	jnz	.next_dent

	ccall	excluded, addr rbp + WF.full_path, r14
	test	eax, eax
	jnz	.next_dent

	mov	eax, dword [rbp + WF.stat_buf + Stat64.st_mode]
	and	eax, S_IFMT
	xor	ebx, ebx
	cmp	eax, S_IFDIR
	jne	.chk_reg
	mov	bl, 1
	jmp	.mode_done
.chk_reg:
	cmp	eax, S_IFREG
	jne	.mode_done
	mov	bh, 1
.mode_done:
	test	bl, bl
	jz	.chk_filter
	ccall	queue_push, addr rbp + WF.full_path, r14

.chk_filter:
	mov	al, byte [opt_type]
	test	al, al
	jz	.type_ok
	cmp	al, 1
	jne	.need_dir
	test	bh, bh
	jz	.next_dent
	jmp	.type_ok
.need_dir:
	test	bl, bl
	jz	.next_dent

.type_ok:
	test	bh, bh
	jz	.do_score
	ccall	matches_extension, addr rbp + WF.full_path, r14
	test	eax, eax
	jz	.next_dent

.do_score:
	ccall	match_score, addr rbp + WF.full_path, r14, addr rbp + WF.lower_buf
	mov	r15, rax

	test	r15, r15
	jnz	.do_add
	cmp	byte [opt_content], 0
	je	.next_dent
	test	bh, bh
	jz	.next_dent
	ccall	content_matches, addr rbp + WF.full_path, qword [rbp + WF.stat_buf + Stat64.st_size], qword [rbp + WF.content_buf]
	test	eax, eax
	jz	.next_dent
	mov	r15, 20

.do_add:
	ccall	add_result, r15, addr rbp + WF.full_path, r14
	jmp	.next_dent

.close_dir:
	sys	SYS_CLOSE, qword [rbp + WF.dir_fd]

.finish_dir:
	call	queue_done_one
	jmp	.work_loop

.worker_done:
	mov	rdi, qword [rbp + WF.content_buf]
	test	rdi, rdi
	jz	.done
	sys	SYS_MUNMAP, rdi, MAX_CONTENT_SIZE
.done:
endp

proc mutex_lock, 0, rbx
	mov	rbx, rdi
	xor	eax, eax
	mov	edx, 1
	lock	cmpxchg dword [rbx], edx
	jz	.done
.contended:
	mov	eax, 2
	xchg	dword [rbx], eax
	test	eax, eax
	jz	.done
	futex_wait	rbx, 2
	jmp	.contended
.done:
endp

proc mutex_unlock, 0
	xor	edx, edx
	xchg	dword [rdi], edx
	cmp	edx, 2
	jne	.done
	futex_wake	rdi, 1
.done:
endp

proc queue_push, 0, rbx, r12, r13
	mov	r12, rdi
	mov	r13, rsi
	acquire	queue_lock
	mov	rbx, qword [q_freelist]
	test	rbx, rbx
	jnz	.pop_free
	sys	SYS_MMAP, 0, QSLAB_SIZE, PROT_RW, MAP_PRIV_ANON, -1, 0
	test	rax, rax
	js	.oom
	mov	rbx, rax
	mov	ecx, QSLAB_COUNT - 1
	mov	rdx, rax
.chain_slab:
	lea	rsi, [rdx + sizeof.QNode]
	mov	qword [rdx + QNode.next], rsi
	mov	rdx, rsi
	dec	ecx
	jnz	.chain_slab
	mov	qword [rdx + QNode.next], 0
	mov	rax, qword [rbx + QNode.next]
	mov	qword [q_freelist], rax
	jmp	.have_node

.pop_free:
	mov	rax, qword [rbx + QNode.next]
	mov	qword [q_freelist], rax

.have_node:
	mov	qword [rbx + QNode.next], 0
	mov	qword [rbx + QNode.len], r13
	lea	rdi, [rbx + QNode.path]
	mov	rsi, r12
	lea	rcx, [r13 + 1]
	rep	movsb

	mov	rax, qword [q_tail]
	test	rax, rax
	jz	.first_node
	mov	qword [rax + QNode.next], rbx
	mov	qword [q_tail], rbx
	jmp	.update_cnt
.first_node:
	mov	qword [q_head], rbx
	mov	qword [q_tail], rbx
.update_cnt:
	inc	qword [pending]
	inc	dword [queue_seq]
	release
	futex_wake	queue_seq, 1
	jmp	.done

.oom:
	release
.done:
endp

proc queue_pop, 0, rbx, r12, r13
	mov	r12, rdi
.retry:
	acquire	queue_lock
	mov	rbx, qword [q_head]
	test	rbx, rbx
	jz	.empty
	mov	rax, qword [rbx + QNode.next]
	mov	qword [q_head], rax
	test	rax, rax
	jnz	.has_more
	mov	qword [q_tail], 0
.has_more:
	mov	r13, qword [rbx + QNode.len]
	mov	rdi, r12
	lea	rsi, [rbx + QNode.path]
	lea	rcx, [r13 + 1]
	rep	movsb
	mov	rax, qword [q_freelist]
	mov	qword [rbx + QNode.next], rax
	mov	qword [q_freelist], rbx
	release
	mov	eax, 1
	mov	rdx, r13
	jmp	.done

.empty:
	cmp	qword [pending], 0
	jne	.wait_q
	release
	xor	eax, eax
	xor	edx, edx
	jmp	.done

.wait_q:
	mov	r13d, dword [queue_seq]
	release
	futex_wait	queue_seq, r13
	jmp	.retry
.done:
endp

proc queue_done_one, 0
	acquire	queue_lock
	dec	qword [pending]
	jnz	.not_last
	inc	dword [queue_seq]
	release
	futex_wake	queue_seq, 7FFFFFFFh
	jmp	.done
.not_last:
	release
.done:
endp

proc add_result, 0, rbx, r12, r13, r14, r15
	mov	r12, rdi
	mov	r13, rsi
	mov	r14, rdx
	test	r12, r12
	jle	.done

	acquire	result_lock
	lea	rbx, [r14 + 1]
	cmp	qword [arena_rem], rbx
	jae	.arena_ok
	sys	SYS_MMAP, 0, ARENA_SIZE, PROT_RW, MAP_PRIV_ANON, -1, 0
	test	rax, rax
	js	.unlock_done
	mov	qword [arena_ptr], rax
	mov	qword [arena_rem], ARENA_SIZE

.arena_ok:
	mov	r15, qword [arena_ptr]
	mov	rdi, r15
	mov	rsi, r13
	mov	rcx, rbx
	rep	movsb
	add	qword [arena_ptr], rbx
	sub	qword [arena_rem], rbx

	mov	rax, qword [results_count]
	cmp	rax, qword [results_cap]
	jb	.store_res
	mov	rdx, qword [results_cap]
	test	rdx, rdx
	jnz	.grow_res
	sys	SYS_MMAP, 0, 4096 * sizeof.Result, PROT_RW, MAP_PRIV_ANON, -1, 0
	test	rax, rax
	js	.unlock_done
	mov	qword [results_ptr], rax
	mov	qword [results_cap], 4096
	jmp	.store_res

.grow_res:
	mov	rbx, rdx
	shl	rbx, 4
	lea	rcx, [rbx * 2]
	sys	SYS_MREMAP, qword [results_ptr], rbx, rcx, MREMAP_MAYMOVE
	test	rax, rax
	js	.unlock_done
	mov	qword [results_ptr], rax
	shl	qword [results_cap], 1

.store_res:
	mov	rax, qword [results_count]
	mov	rdx, qword [results_ptr]
	shl	rax, 4
	mov	qword [rdx + rax + Result.score], r12
	mov	qword [rdx + rax + Result.path_ptr], r15
	inc	qword [results_count]
	inc	qword [matched]

.unlock_done:
	release
.done:
endp

proc excluded, 0, rbx
	mov	ebx, excl_prefixes
.loop:
	movzx	eax, byte [rbx]
	test	eax, eax
	jz	.no
	lea	rdx, [rbx + 1]
	lea	rbx, [rdx + rax]
	cmp	rsi, rax
	jb	.loop
	xor	ecx, ecx
.cmp_pfx:
	mov	r8b, byte [rdi + rcx]
	cmp	r8b, byte [rdx + rcx]
	jne	.loop
	inc	rcx
	cmp	rcx, rax
	jb	.cmp_pfx
	cmp	rsi, rax
	je	.yes
	cmp	byte [rdi + rax], '/'
	je	.yes
	jmp	.loop
.yes:
	mov	eax, 1
	jmp	.done
.no:
	xor	eax, eax
.done:
endp

proc matches_extension, 0, rbx
	mov	r10, qword [ext_len]
	test	r10, r10
	jz	.yes

	mov	rcx, rsi
.find_slash:
	test	rcx, rcx
	jz	.got_fname
	cmp	byte [rdi + rcx - 1], '/'
	je	.got_fname
	dec	rcx
	jmp	.find_slash

.got_fname:
	lea	r8, [rdi + rcx]
	mov	r9, rsi
	sub	r9, rcx
	cmp	r9, 1
	jbe	.no
	cmp	r9, 2
	jne	.find_dot
	cmp	word [r8], '..'
	je	.no

.find_dot:
	mov	rcx, r9
.dot_loop:
	dec	rcx
	jz	.no
	cmp	byte [r8 + rcx], '.'
	jne	.dot_loop

	mov	rdx, r9
	sub	rdx, rcx
	cmp	rdx, r10
	jne	.no
	lea	rsi, [r8 + rcx]
	mov	ebx, lower_tbl
	mov	r11d, ext_buf
	xor	ecx, ecx
.cmp_ext:
	movzx	eax, byte [rsi + rcx]
	mov	al, byte [rbx + rax]
	cmp	al, byte [r11 + rcx]
	jne	.no
	inc	rcx
	cmp	rcx, r10
	jb	.cmp_ext

.yes:
	mov	eax, 1
	jmp	.done
.no:
	xor	eax, eax
.done:
endp

proc content_matches, 0, rbx, r12, r13, r14, r15
	test	rdx, rdx
	jz	.no
	test	rsi, rsi
	jle	.no
	cmp	rsi, MAX_CONTENT_SIZE
	ja	.no
	cmp	rsi, qword [query_len]
	jb	.no

	mov	rbx, rdi
	mov	r12, rdx
	sys	SYS_OPENAT, AT_FDCWD, rbx, O_FILE_FLAGS, 0
	test	rax, rax
	js	.no
	mov	r13, rax
	xor	r14d, r14d

.read_loop:
	mov	r15, MAX_CONTENT_SIZE
	sub	r15, r14
	jz	.close_fd
	lea	rbx, [r12 + r14]
	sys	SYS_READ, r13, rbx, r15
	cmp	rax, -4
	je	.read_loop
	test	rax, rax
	jle	.close_fd
	add	r14, rax
	jmp	.read_loop

.close_fd:
	sys	SYS_CLOSE, r13
	cmp	r14, qword [query_len]
	jb	.no

	mov	ebx, lower_tbl
	xor	ecx, ecx
.scan_buf:
	movzx	eax, byte [r12 + rcx]
	test	al, al
	jz	.no
	mov	al, byte [rbx + rax]
	mov	byte [r12 + rcx], al
	inc	rcx
	cmp	rcx, r14
	jb	.scan_buf

	ccall	mem_find, r12, r14, query_buf, qword [query_len]
	jmp	.done

.no:
	xor	eax, eax
.done:
endp

proc match_score, 0, rbx, r12, r13, r14, r15
	mov	r12, rdx
	mov	r13, rsi
	mov	ebx, lower_tbl
	xor	ecx, ecx
.lower_loop:
	cmp	rcx, r13
	jae	.lower_done
	movzx	eax, byte [rdi + rcx]
	mov	al, byte [rbx + rax]
	mov	byte [r12 + rcx], al
	inc	rcx
	jmp	.lower_loop
.lower_done:
	mov	byte [r12 + r13], 0

	mov	rcx, r13
.find_slash:
	test	rcx, rcx
	jz	.got_name
	cmp	byte [r12 + rcx - 1], '/'
	je	.got_name
	dec	rcx
	jmp	.find_slash

.got_name:
	lea	r14, [r12 + rcx]
	mov	r15, r13
	sub	r15, rcx

	mov	rax, qword [query_len]
	cmp	r15, rax
	jne	.chk_prefix
	ccall	mem_eq, r14, query_buf, rax
	test	eax, eax
	jz	.chk_prefix
	mov	eax, 100
	jmp	.done

.chk_prefix:
	mov	rax, qword [query_len]
	cmp	r15, rax
	jb	.chk_name_sub
	ccall	mem_eq, r14, query_buf, rax
	test	eax, eax
	jz	.chk_name_sub
	mov	eax, 90
	jmp	.done

.chk_name_sub:
	ccall	mem_find, r14, r15, query_buf, qword [query_len]
	test	eax, eax
	jz	.chk_path_sub
	mov	eax, 80
	jmp	.done

.chk_path_sub:
	ccall	mem_find, r12, r13, query_buf, qword [query_len]
	test	eax, eax
	jz	.chk_fuzzy
	mov	eax, 60
	jmp	.done

.chk_fuzzy:
	cmp	byte [opt_fuzzy], 0
	je	.ret_zero

	mov	ebx, 999
	xor	r12d, r12d
.tok_loop:
	cmp	r12, r15
	jae	.fuzzy_done
	mov	r13, r12
.tok_end:
	cmp	r13, r15
	jae	.tok_eval
	movzx	eax, byte [r14 + r13]
	cmp	byte [delim_tbl + rax], 0
	jne	.tok_eval
	inc	r13
	jmp	.tok_end

.tok_eval:
	mov	rax, r13
	sub	rax, r12
	ccall	edit_distance, addr r14 + r12, rax, query_buf, qword [query_len]
	cmp	eax, ebx
	cmovl	ebx, eax
	lea	r12, [r13 + 1]
	jmp	.tok_loop

.fuzzy_done:
	cmp	ebx, 2
	jg	.ret_zero
	mov	eax, 40
	sub	eax, ebx
	jmp	.done

.ret_zero:
	xor	eax, eax
.done:
endp

proc edit_distance, sizeof.ED, rbx, r12, r13, r14, r15
	cmp	rsi, 256
	ja	.too_big
	cmp	rcx, 256
	ja	.too_big

	mov	r8, rdi
	mov	r9, rsi
	mov	r10, rdx
	mov	r11, rcx
	lea	r14, [rbp + ED.dp_prev]
	lea	r15, [rbp + ED.dp_curr]

	xor	ecx, ecx
.init_prev:
	mov	dword [r14 + rcx * 4], ecx
	inc	rcx
	cmp	rcx, r11
	jbe	.init_prev

	test	r9, r9
	jz	.finish
	mov	r12, 1
.outer:
	mov	dword [r15], r12d
	mov	bl, byte [r8 + r12 - 1]
	test	r11, r11
	jz	.swap_rows
	mov	r13, 1
.inner:
	mov	eax, dword [r14 + r13 * 4]
	inc	eax
	mov	edx, dword [r15 + r13 * 4 - 4]
	inc	edx
	cmp	edx, eax
	cmovl	eax, edx
	mov	edx, dword [r14 + r13 * 4 - 4]
	cmp	bl, byte [r10 + r13 - 1]
	je	.same_ch
	inc	edx
.same_ch:
	cmp	edx, eax
	cmovl	eax, edx
	mov	dword [r15 + r13 * 4], eax
	inc	r13
	cmp	r13, r11
	jbe	.inner

.swap_rows:
	xchg	r14, r15
	inc	r12
	cmp	r12, r9
	jbe	.outer

.finish:
	mov	eax, dword [r14 + r11 * 4]
	jmp	.done

.too_big:
	mov	eax, 999
.done:
endp

proc heapsort_results, 0, rbx, r12, r13, r14
	cmp	rsi, 2
	jb	.done
	mov	r12, rdi
	mov	r13, rsi
	mov	r14, r13
	shr	r14, 1
.heapify:
	test	r14, r14
	jz	.extract_init
	dec	r14
	ccall	sift_down, r12, r14, r13
	jmp	.heapify

.extract_init:
	lea	r14, [r13 - 1]
.extract:
	test	r14, r14
	jz	.done
	mov	rax, r14
	shl	rax, 4
	lea	rsi, [r12 + rax]
	mov	rax, qword [r12 + Result.score]
	mov	rdx, qword [r12 + Result.path_ptr]
	mov	rcx, qword [rsi + Result.score]
	mov	rbx, qword [rsi + Result.path_ptr]
	mov	qword [r12 + Result.score], rcx
	mov	qword [r12 + Result.path_ptr], rbx
	mov	qword [rsi + Result.score], rax
	mov	qword [rsi + Result.path_ptr], rdx
	ccall	sift_down, r12, 0, r14
	dec	r14
	jmp	.extract
.done:
endp

proc sift_down, 0, rbx, r12, r13, r14, r15
	mov	r12, rdi
	mov	r13, rsi
	mov	r14, rdx
.loop:
	lea	r15, [r13 * 2 + 1]
	cmp	r15, r14
	jae	.done
	mov	rbx, r13

	mov	rax, r15
	shl	rax, 4
	mov	rcx, rbx
	shl	rcx, 4
	ccall	result_is_worse, addr r12 + rax, addr r12 + rcx
	test	eax, eax
	jz	.chk_right
	mov	rbx, r15

.chk_right:
	inc	r15
	cmp	r15, r14
	jae	.chk_swap
	mov	rax, r15
	shl	rax, 4
	mov	rcx, rbx
	shl	rcx, 4
	ccall	result_is_worse, addr r12 + rax, addr r12 + rcx
	test	eax, eax
	jz	.chk_swap
	mov	rbx, r15

.chk_swap:
	cmp	rbx, r13
	je	.done
	mov	rax, r13
	shl	rax, 4
	lea	rdi, [r12 + rax]
	mov	rax, rbx
	shl	rax, 4
	lea	rsi, [r12 + rax]
	mov	rax, qword [rdi + Result.score]
	mov	rdx, qword [rdi + Result.path_ptr]
	mov	rcx, qword [rsi + Result.score]
	mov	r8, qword [rsi + Result.path_ptr]
	mov	qword [rdi + Result.score], rcx
	mov	qword [rdi + Result.path_ptr], r8
	mov	qword [rsi + Result.score], rax
	mov	qword [rsi + Result.path_ptr], rdx
	mov	r13, rbx
	jmp	.loop
.done:
endp

proc result_is_worse, 0
	mov	rax, qword [rdi + Result.score]
	mov	rdx, qword [rsi + Result.score]
	cmp	rax, rdx
	jl	.yes
	jg	.no
	mov	rdi, qword [rdi + Result.path_ptr]
	mov	rsi, qword [rsi + Result.path_ptr]
.cmp_path:
	movzx	eax, byte [rdi]
	movzx	edx, byte [rsi]
	cmp	eax, edx
	ja	.yes
	jb	.no
	test	eax, eax
	jz	.no
	inc	rdi
	inc	rsi
	jmp	.cmp_path
.yes:
	mov	eax, 1
	jmp	.done
.no:
	xor	eax, eax
.done:
endp

proc write_all, 0, r12, r13, r14
	mov	r12, rdi
	mov	r13, rsi
	mov	r14, rdx
.loop:
	test	r14, r14
	jz	.done
	sys	SYS_WRITE, r12, r13, r14
	cmp	rax, -4
	je	.loop
	test	rax, rax
	jle	.done
	add	r13, rax
	sub	r14, rax
	jmp	.loop
.done:
endp

proc str_len, 0
	xor	eax, eax
.loop:
	cmp	byte [rdi + rax], 0
	je	.done
	inc	rax
	jmp	.loop
.done:
endp

proc str_eq, 0
.loop:
	movzx	eax, byte [rdi]
	movzx	edx, byte [rsi]
	cmp	eax, edx
	jne	.no
	test	eax, eax
	jz	.yes
	inc	rdi
	inc	rsi
	jmp	.loop
.yes:
	mov	eax, 1
	jmp	.done
.no:
	xor	eax, eax
.done:
endp

proc copy_lower_z, 0, rbx
	mov	ebx, lower_tbl
	xor	ecx, ecx
	test	rdx, rdx
	jz	.done_zero
	dec	rdx
.loop:
	cmp	rcx, rdx
	jae	.term
	movzx	eax, byte [rdi + rcx]
	test	al, al
	jz	.term
	mov	al, byte [rbx + rax]
	mov	byte [rsi + rcx], al
	inc	rcx
	jmp	.loop
.term:
	mov	byte [rsi + rcx], 0
	mov	rax, rcx
	jmp	.done
.done_zero:
	xor	eax, eax
.done:
endp

proc mem_eq, 0
	xor	ecx, ecx
.loop:
	cmp	rcx, rdx
	jae	.yes
	mov	al, byte [rdi + rcx]
	cmp	al, byte [rsi + rcx]
	jne	.no
	inc	rcx
	jmp	.loop
.yes:
	mov	eax, 1
	jmp	.done
.no:
	xor	eax, eax
.done:
endp

proc mem_find, 0, rbx
	test	rcx, rcx
	jz	.yes
	cmp	rcx, rsi
	ja	.no
	sub	rsi, rcx
	mov	bl, byte [rdx]
	xor	r8d, r8d
.outer:
	cmp	byte [rdi + r8], bl
	jne	.next
	mov	r9, 1
.inner:
	cmp	r9, rcx
	jae	.yes
	lea	r10, [r8 + r9]
	mov	al, byte [rdi + r10]
	cmp	al, byte [rdx + r9]
	jne	.next
	inc	r9
	jmp	.inner
.next:
	inc	r8
	cmp	r8, rsi
	jbe	.outer
.no:
	xor	eax, eax
	jmp	.done
.yes:
	mov	eax, 1
.done:
endp

proc parse_u64, 0
	xor	eax, eax
	movzx	ecx, byte [rdi]
	test	cl, cl
	jz	.bad
	mov	r10, 10
.loop:
	movzx	ecx, byte [rdi]
	test	cl, cl
	jz	.ok
	sub	cl, '0'
	cmp	cl, 9
	ja	.bad
	mul	r10
	test	rdx, rdx
	jnz	.bad
	add	rax, rcx
	jc	.bad
	inc	rdi
	jmp	.loop
.ok:
	mov	edx, 1
	jmp	.done
.bad:
	xor	eax, eax
	xor	edx, edx
.done:
endp

proc u64_to_dec, 0
	mov	rax, rdi
	mov	r8, rsi
	test	rax, rax
	jnz	.conv
	mov	byte [r8], '0'
	mov	eax, 1
	jmp	.done
.conv:
	mov	r9, r8
	mov	r10, 10
.div_loop:
	xor	edx, edx
	div	r10
	add	dl, '0'
	mov	byte [r9], dl
	inc	r9
	test	rax, rax
	jnz	.div_loop
	mov	rax, r9
	sub	rax, r8
	mov	rdi, r8
	lea	rsi, [r9 - 1]
.rev:
	cmp	rdi, rsi
	jae	.done
	mov	cl, byte [rdi]
	mov	dl, byte [rsi]
	mov	byte [rdi], dl
	mov	byte [rsi], cl
	inc	rdi
	dec	rsi
	jmp	.rev
.done:
endp

proc normalize_path, 0, rbx, r12
	mov	r12, rsi
	mov	rbx, rsi
.scan:
	mov	al, byte [rdi]
	test	al, al
	jz	.finish
	cmp	al, '/'
	jne	.seg
	inc	rdi
	jmp	.scan

.seg:
	mov	r8, rdi
.seg_end:
	mov	al, byte [rdi]
	test	al, al
	jz	.seg_got
	cmp	al, '/'
	je	.seg_got
	inc	rdi
	jmp	.seg_end

.seg_got:
	mov	rcx, rdi
	sub	rcx, r8
	cmp	rcx, 1
	jne	.chk_dotdot
	cmp	byte [r8], '.'
	je	.scan

.chk_dotdot:
	cmp	rcx, 2
	jne	.emit_seg
	cmp	word [r8], '..'
	jne	.emit_seg
	cmp	rbx, r12
	je	.scan
.pop_seg:
	dec	rbx
	cmp	rbx, r12
	je	.scan
	cmp	byte [rbx], '/'
	jne	.pop_seg
	jmp	.scan

.emit_seg:
	mov	byte [rbx], '/'
	inc	rbx
	xor	edx, edx
.copy_seg:
	mov	al, byte [r8 + rdx]
	mov	byte [rbx], al
	inc	rbx
	inc	rdx
	cmp	rdx, rcx
	jb	.copy_seg
	jmp	.scan

.finish:
	cmp	rbx, r12
	jne	.term
	mov	byte [rbx], '/'
	inc	rbx
.term:
	mov	byte [rbx], 0
	mov	rax, rbx
	sub	rax, r12
endp

proc get_cpu_count, sizeof.AffFrame
	sys	SYS_SCHED_GETAFFINITY, 0, 128, addr rbp + AffFrame.mask
	test	rax, rax
	jle	.fallback
	xor	ecx, ecx
	xor	edx, edx
	lea	rdi, [rbp + AffFrame.mask]
.byte_loop:
	cmp	rcx, rax
	jae	.clamp
	movzx	esi, byte [rdi + rcx]
.bit_loop:
	test	esi, esi
	jz	.next_byte
	lea	r8d, [esi - 1]
	and	esi, r8d
	inc	edx
	jmp	.bit_loop
.next_byte:
	inc	rcx
	jmp	.byte_loop
.clamp:
	test	edx, edx
	jz	.fallback
	cmp	edx, MAX_THREADS
	jbe	.ret_cnt
	mov	edx, MAX_THREADS
.ret_cnt:
	mov	eax, edx
	jmp	.done
.fallback:
	mov	eax, 1
.done:
endp

segment readable writeable

queue_lock	rd	1
result_lock	rd	1
queue_seq	rd	1
active_workers	rd	1

opt_fuzzy	rb	1
opt_content	rb	1
opt_type	rb	1
		rb	5

query_len	rq	1
ext_len		rq	1
result_limit	rq	1
pending		rq	1
visited		rq	1
matched		rq	1

q_head		rq	1
q_tail		rq	1
q_freelist	rq	1

arena_ptr	rq	1
arena_rem	rq	1
results_ptr	rq	1
results_count	rq	1
results_cap	rq	1

query_buf	rb	MAX_PATH
ext_buf		rb	MAX_PATH
root_tmp1	rb	MAX_PATH
root_tmp2	rb	MAX_PATH
stat_tmp	rb	sizeof.Stat64
out_buf		rb	MAX_PATH + 128

